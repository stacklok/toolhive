// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
	"k8s.io/utils/ptr"

	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	// defaultEnvoyImage is pinned by tag+digest for supply-chain integrity.
	// TOOLHIVE_ENVOY_IMAGE overrides must use Envoy v1.39+ with DFP
	// resolved_address_filter support.
	defaultEnvoyImage = "envoyproxy/envoy:distroless-v1.39.1@sha256:eb2c01c13125d1629637cb4e4cce7207009fb7cc2c8027f9742758549d15b6f4"

	// Protobuf type URLs required by Envoy's protobuf-JSON bootstrap format.
	// Every typed_config field must carry an @type URL or Envoy will reject the
	// config on startup.
	typeHCM        = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager"
	typeHTTPRBAC   = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC"
	typeDFPFilter  = "type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig"
	typeRouter     = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"
	typeDFPCluster = "type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig"

	// dfpCacheName is the shared DNS cache config name used by both the DFP
	// HTTP filter and the DFP cluster extension.
	dfpCacheName = "dynamic_forward_proxy_cache_config"

	// dfpClusterName is the cluster referenced by the egress route config.
	dfpClusterName = "dynamic_forward_proxy_cluster"

	// ingressClusterName is the cluster referenced by the ingress route config.
	ingressClusterName = "ingress_upstream"

	// runnerPolicy names the ingress RBAC policy that admits only requests
	// with the deployment's ingress token (see buildIngressTokenRBAC).
	runnerPolicy = "proxy-runner"

	// workloadPolicy names the egress RBAC policy that admits only clients on
	// the workload's internal network (see buildWorkloadClientRBAC).
	workloadPolicy = "workload"
)

func getEnvoyImage() string {
	if img := os.Getenv("TOOLHIVE_ENVOY_IMAGE"); img != "" {
		return img
	}
	return defaultEnvoyImage
}

// ── Bootstrap ────────────────────────────────────────────────────────────────

// envoyBootstrap is the top-level Envoy bootstrap configuration.
// The admin interface is intentionally omitted: Envoy does not start an admin
// server when the field is absent, eliminating the attack surface at runtime.
type envoyBootstrap struct {
	StaticResources envoyStaticResources `json:"static_resources"`
}

// envoyStaticResources holds the static listeners and clusters.
type envoyStaticResources struct {
	Listeners []envoyListener `json:"listeners,omitempty"`
	Clusters  []envoyCluster  `json:"clusters,omitempty"`
}

// ── Address types ────────────────────────────────────────────────────────────

// envoyAddress wraps a socket address for Envoy config.
type envoyAddress struct {
	SocketAddress envoySocketAddress `json:"socket_address"`
}

// envoySocketAddress is an IP + port pair used throughout Envoy config.
type envoySocketAddress struct {
	Address   string `json:"address"`
	PortValue int    `json:"port_value"`
}

// ── Listener / filter chain ──────────────────────────────────────────────────

// envoyListener is an Envoy listener binding on a socket address.
type envoyListener struct {
	Name         string             `json:"name"`
	Address      envoyAddress       `json:"address"`
	FilterChains []envoyFilterChain `json:"filter_chains"`
}

// envoyFilterChain is a sequence of network-level filters applied to matching
// connections.
type envoyFilterChain struct {
	Filters []envoyNetworkFilter `json:"filters"`
}

// envoyNetworkFilter is a named network filter whose typed config is an
// arbitrary protobuf-JSON object (e.g. envoyHCM). The any type lets us embed
// concrete structs directly so that JSON serialisation includes @type.
type envoyNetworkFilter struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// ── HttpConnectionManager ───────────────────────────────────────────────────

// envoyHCM is the typed config for
// envoy.filters.network.http_connection_manager.
type envoyHCM struct {
	Type       string           `json:"@type"`
	StatPrefix string           `json:"stat_prefix"`
	AccessLog  []envoyAccessLog `json:"access_log,omitempty"`
	// StreamIdleTimeout caps how long a stream may be idle. Envoy defaults it to
	// 5m, which would reap a sparse-but-open SSE stream; "0s" disables it.
	StreamIdleTimeout string               `json:"stream_idle_timeout,omitempty"`
	UpgradeConfigs    []envoyUpgradeConfig `json:"upgrade_configs,omitempty"`
	HTTPFilters       []envoyHTTPFilter    `json:"http_filters"`
	RouteConfig       *envoyRouteConfig    `json:"route_config,omitempty"`
	// LocalReplyConfig rewrites the replies Envoy generates itself, never an
	// upstream response.
	LocalReplyConfig *envoyLocalReplyConfig `json:"local_reply_config,omitempty"`
}

// envoyLocalReplyConfig customizes Envoy's own replies.
type envoyLocalReplyConfig struct {
	Mappers []envoyLocalReplyMapper `json:"mappers"`
}

// envoyLocalReplyMapper adds headers to the local replies its filter matches.
type envoyLocalReplyMapper struct {
	Filter       envoyStatusCodeFilter    `json:"filter"`
	HeadersToAdd []envoyHeaderValueOption `json:"headers_to_add"`
}

// envoyStatusCodeFilter is an access log filter on the response status code.
type envoyStatusCodeFilter struct {
	StatusCodeFilter struct {
		Comparison struct {
			Op    string `json:"op"`
			Value struct {
				DefaultValue int    `json:"default_value"`
				RuntimeKey   string `json:"runtime_key"`
			} `json:"value"`
		} `json:"comparison"`
	} `json:"status_code_filter"`
}

// envoyHeaderValueOption is a header to add, replacing any of the same name.
type envoyHeaderValueOption struct {
	Header struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"header"`
	AppendAction string `json:"append_action"`
}

// ingressRefusedReplyConfig marks the ingress's own 403, which only its RBAC
// filter sends (a request without the ingress token), with
// runtime.IngressRefusedHeader. Local reply mappers never see upstream
// responses, so a 403 from the MCP server is not marked.
func ingressRefusedReplyConfig() *envoyLocalReplyConfig {
	var mapper envoyLocalReplyMapper
	comparison := &mapper.Filter.StatusCodeFilter.Comparison
	comparison.Op = "EQ"
	comparison.Value.DefaultValue = http.StatusForbidden
	comparison.Value.RuntimeKey = "toolhive.ingress_refused_status"
	var marker envoyHeaderValueOption
	marker.Header.Key = strings.ToLower(runtime.IngressRefusedHeader)
	marker.Header.Value = "true"
	marker.AppendAction = "OVERWRITE_IF_EXISTS_OR_ADD"
	mapper.HeadersToAdd = []envoyHeaderValueOption{marker}
	return &envoyLocalReplyConfig{Mappers: []envoyLocalReplyMapper{mapper}}
}

// envoyAccessLog configures request access logging for an HCM.
type envoyAccessLog struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// envoyStdoutAccessLog is the typed config for envoy.access_loggers.stdout.
type envoyStdoutAccessLog struct {
	Type string `json:"@type"`
}

const typeStdoutAccessLog = "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog"

func stdoutAccessLog() []envoyAccessLog {
	return []envoyAccessLog{{
		Name:        "envoy.access_loggers.stdout",
		TypedConfig: &envoyStdoutAccessLog{Type: typeStdoutAccessLog},
	}}
}

// envoyUpgradeConfig enables HTTP upgrade protocols (e.g. CONNECT) in HCM.
type envoyUpgradeConfig struct {
	UpgradeType   string              `json:"upgrade_type"`
	ConnectConfig *envoyConnectConfig `json:"connect_config,omitempty"`
}

// envoyHTTPFilter is a named HTTP-layer filter embedded inside HCM.
type envoyHTTPFilter struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// ── RBAC ─────────────────────────────────────────────────────────────────────

// envoyHTTPRBAC is the typed config for envoy.filters.http.rbac.
type envoyHTTPRBAC struct {
	Type  string         `json:"@type"`
	Rules envoyRBACRules `json:"rules"`
}

// envoyRBACRules holds the RBAC action and policy map.
// CRITICAL: Policies must NOT have omitempty. An empty map serializes as {} and
// is intentional — an absent field would silently turn deny-all into allow-all.
type envoyRBACRules struct {
	Action   string                     `json:"action"`
	Policies map[string]envoyRBACPolicy `json:"policies"`
}

// envoyRBACPolicy pairs permissions with principals for a single RBAC policy.
type envoyRBACPolicy struct {
	Permissions []envoyPermission `json:"permissions"`
	Principals  []envoyPrincipal  `json:"principals"`
}

// envoyPermission matches a request by various criteria. Exactly one field
// should be set per permission entry.
type envoyPermission struct {
	Any     *bool               `json:"any,omitempty"`
	Header  *envoyHeaderMatcher `json:"header,omitempty"`
	OrRules *envoyOrRules       `json:"or_rules,omitempty"`
}

// envoyOrRules composes multiple permissions with logical OR.
type envoyOrRules struct {
	Rules []envoyPermission `json:"rules"`
}

// envoyHeaderMatcher matches an HTTP header value.
type envoyHeaderMatcher struct {
	Name        string            `json:"name"`
	StringMatch *envoyStringMatch `json:"string_match,omitempty"`
}

// envoyStringMatch matches a string by exact value, prefix, suffix, or regex.
type envoyStringMatch struct {
	Exact     string          `json:"exact,omitempty"`
	Prefix    string          `json:"prefix,omitempty"`
	Suffix    string          `json:"suffix,omitempty"`
	SafeRegex *envoySafeRegex `json:"safe_regex,omitempty"`
}

// envoySafeRegex is an RE2 regex matcher. Envoy anchors the pattern fully
// (implicit ^ and $), so the pattern must match the entire input.
type envoySafeRegex struct {
	Regex string `json:"regex"`
}

// envoyPrincipal matches a downstream principal. Any:true is a wildcard.
// Exactly one field should be set: Principal is a protobuf oneof, so every
// field is omitempty.
type envoyPrincipal struct {
	Any            bool            `json:"any,omitempty"`
	DirectRemoteIP *envoyCIDRRange `json:"direct_remote_ip,omitempty"`
}

// ── DFP filter ───────────────────────────────────────────────────────────────

// envoyDFPFilter is the typed config for
// envoy.filters.http.dynamic_forward_proxy.
type envoyDFPFilter struct {
	Type           string        `json:"@type"`
	DNSCacheConfig envoyDNSCache `json:"dns_cache_config"`
}

// envoyDNSCache is the shared DNS cache config referenced by both the DFP
// HTTP filter and the DFP cluster extension.
type envoyDNSCache struct {
	Name                  string               `json:"name"`
	DNSLookupFamily       string               `json:"dns_lookup_family"`
	ResolvedAddressFilter *envoyAddressMatcher `json:"resolved_address_filter,omitempty"`
}

// envoyAddressMatcher filters resolved DNS addresses against exact gateway CIDRs.
type envoyAddressMatcher struct {
	Ranges []envoyCIDRRange `json:"ranges"`
}

type envoyCIDRRange struct {
	AddressPrefix string `json:"address_prefix"`
	PrefixLen     int    `json:"prefix_len"`
}

// embeddedIPv4Forms returns, for each IPv4 prefix, the IPv6 prefixes that
// embed it: IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96, RFC 6052) and
// 6to4 (2002::/16). The Envoy DNS cache filter refuses them with the IPv4
// ranges, so the result does not depend on how Envoy treats an IPv6 literal;
// they are dormant while DFP DNS is V4_ONLY. Squid matches an IPv4-mapped
// address against the IPv4 range itself and refuses the other forms through
// squidEmbeddedIPv4Forms.
func embeddedIPv4Forms(prefixes []netip.Prefix) []netip.Prefix {
	var forms []netip.Prefix
	for _, prefix := range prefixes {
		if !prefix.Addr().Is4() {
			continue
		}
		v4 := prefix.Addr().As4()
		var mapped, nat64, sixToFour [16]byte
		mapped[10], mapped[11] = 0xff, 0xff
		copy(mapped[12:], v4[:])
		nat64[1], nat64[2], nat64[3] = 0x64, 0xff, 0x9b
		copy(nat64[12:], v4[:])
		sixToFour[0], sixToFour[1] = 0x20, 0x02
		copy(sixToFour[2:6], v4[:])
		forms = append(forms,
			netip.PrefixFrom(netip.AddrFrom16(mapped), 96+prefix.Bits()),
			netip.PrefixFrom(netip.AddrFrom16(nat64), 96+prefix.Bits()),
			netip.PrefixFrom(netip.AddrFrom16(sixToFour), 16+prefix.Bits()))
	}
	return forms
}

// buildDFPDNSCache builds the DNS cache shared by the DFP filter and cluster.
// Its resolved-address filter removes every answer in the gateways (unless
// --allow-docker-gateway) and in spec.blockedDestinations, with the IPv6
// forms that embed them, before the cluster can connect to it, so the address
// checked is the address connected to, for names and IP literals in any form
// alike. With --allow-docker-gateway the gateways are cut out of the blocked
// ranges, so a gateway inside a refused range stays reachable.
//
// The cache is shared by every request, so when the list applies only because
// of a wildcard allow_host entry, Envoy also applies it to the profile's exact
// host names. Exact IP-literal entries are cut out of the ranges like the
// gateways, so they stay reachable (except under a profile that allows any
// host, where the listed hosts get no exemption, as on Squid).
func buildDFPDNSCache(spec proxySpec) envoyDNSCache {
	cache := envoyDNSCache{Name: dfpCacheName, DNSLookupFamily: "V4_ONLY"}
	destinations := spec.blockedDestinations(envoyNilProfileAllowsAll)
	var exempt []netip.Addr
	if !spec.allowsAnyHost(envoyNilProfileAllowsAll) {
		_, exact := spec.wildcardHosts()
		for _, host := range exact {
			if addr, err := netip.ParseAddr(host); err == nil {
				exempt = append(exempt, addr)
			}
		}
	}
	var blocked []netip.Prefix
	if spec.AllowDockerGateway {
		blocked = excludeAddrs(destinations, append(exempt, spec.GatewayIPs...))
	} else {
		for _, gateway := range spec.GatewayIPs {
			gateway = gateway.Unmap()
			blocked = append(blocked, netip.PrefixFrom(gateway, gateway.BitLen()))
		}
		blocked = append(blocked, excludeAddrs(destinations, exempt)...)
	}
	if len(blocked) == 0 {
		return cache
	}
	blocked = append(blocked, embeddedIPv4Forms(blocked)...)
	ranges := make([]envoyCIDRRange, len(blocked))
	for i, prefix := range blocked {
		ranges[i] = envoyCIDRRange{AddressPrefix: prefix.Addr().String(), PrefixLen: prefix.Bits()}
	}
	cache.ResolvedAddressFilter = &envoyAddressMatcher{Ranges: ranges}
	return cache
}

// ── Router ────────────────────────────────────────────────────────────────────

// envoyRouter is the typed config for envoy.filters.http.router.
type envoyRouter struct {
	Type string `json:"@type"`
}

// ── Route config ─────────────────────────────────────────────────────────────

// envoyRouteConfig holds the list of virtual hosts for a listener.
type envoyRouteConfig struct {
	VirtualHosts []envoyVirtualHost `json:"virtual_hosts"`
}

// envoyVirtualHost matches requests by domain and dispatches to a cluster.
type envoyVirtualHost struct {
	Name                    string       `json:"name"`
	Domains                 []string     `json:"domains"`
	Routes                  []envoyRoute `json:"routes"`
	RequestHeadersToRemove  []string     `json:"request_headers_to_remove,omitempty"`
	ResponseHeadersToRemove []string     `json:"response_headers_to_remove,omitempty"`
}

// envoyRoute matches a request prefix and forwards it to a cluster.
type envoyRoute struct {
	Match envoyRouteMatch   `json:"match"`
	Route *envoyRouteAction `json:"route,omitempty"`
}

// envoyRouteMatch matches incoming requests by URI prefix or CONNECT method.
// Exactly one of Prefix or ConnectMatcher must be set.
type envoyRouteMatch struct {
	Prefix         string               `json:"prefix,omitempty"`
	ConnectMatcher *envoyConnectMatcher `json:"connect_matcher,omitempty"`
}

// envoyConnectMatcher matches HTTP CONNECT requests (used for HTTPS tunneling).
type envoyConnectMatcher struct{}

// envoyRouteAction forwards matched requests to an upstream cluster.
type envoyRouteAction struct {
	Cluster string `json:"cluster"`
	// Timeout is the route's total request→response cap. Envoy defaults it to
	// 15s, which truncates long-lived MCP streams (SSE, streamable-http); set
	// "0s" to disable it for proxied traffic.
	Timeout        string               `json:"timeout,omitempty"`
	UpgradeConfigs []envoyUpgradeConfig `json:"upgrade_configs,omitempty"`
}

// envoyConnectConfig is the per-route CONNECT tunnel configuration.
type envoyConnectConfig struct{}

// ── Cluster ───────────────────────────────────────────────────────────────────

// envoyCluster is an Envoy upstream cluster definition.
type envoyCluster struct {
	Name           string `json:"name"`
	ConnectTimeout string `json:"connect_timeout"`
	LbPolicy       string `json:"lb_policy,omitempty"`
	Type           string `json:"type,omitempty"`
	// DnsLookupFamily restricts DNS resolution to IPv4 only. Without this,
	// STRICT_DNS clusters attempt AAAA lookups first, which adds latency in
	// environments where IPv6 is unavailable or times out.
	DnsLookupFamily string               `json:"dns_lookup_family,omitempty"`
	ClusterType     *envoyClusterType    `json:"cluster_type,omitempty"`
	LoadAssignment  *envoyLoadAssignment `json:"load_assignment,omitempty"`
}

// envoyClusterType is the custom cluster discovery extension (e.g. DFP).
type envoyClusterType struct {
	Name        string `json:"name"`
	TypedConfig any    `json:"typed_config"`
}

// envoyDFPClusterConfig is the typed config for
// envoy.clusters.dynamic_forward_proxy.
type envoyDFPClusterConfig struct {
	Type           string        `json:"@type"`
	DNSCacheConfig envoyDNSCache `json:"dns_cache_config"`
}

// envoyLoadAssignment is an EDS-style static load assignment.
type envoyLoadAssignment struct {
	ClusterName string          `json:"cluster_name"`
	Endpoints   []envoyEndpoint `json:"endpoints"`
}

// envoyEndpoint is a group of LB endpoints.
type envoyEndpoint struct {
	LBEndpoints []envoyLBEndpoint `json:"lb_endpoints"`
}

// envoyLBEndpoint is a single upstream endpoint.
type envoyLBEndpoint struct {
	Endpoint envoyEndpointAddress `json:"endpoint"`
}

// envoyEndpointAddress wraps an address for an LB endpoint.
type envoyEndpointAddress struct {
	Address envoyAddress `json:"address"`
}

// ── Builder functions ─────────────────────────────────────────────────────────

// buildEgressListener builds the Envoy listener config for outbound traffic.
//
// The resulting HCM HTTP filter chain is:
//  1. RBAC ALLOW on clients on the workload's internal network
//  2. (when !spec.AllowDockerGateway) RBAC DENY on gateway IP and hostnames
//  3. RBAC ALLOW allowlist — empty policies map is Envoy's deny-all
//  4. dynamic_forward_proxy HTTP filter — removes resolved gateway and blocked
//     addresses (see buildDFPDNSCache)
//  5. router
//
// CONNECT upgrades are enabled so that HTTPS CONNECT tunnels pass through.
func buildEgressListener(spec proxySpec) envoyListener {
	httpFilters := buildEgressHTTPFilters(spec)

	hcm := &envoyHCM{
		Type:              typeHCM,
		StatPrefix:        "egress_http",
		AccessLog:         stdoutAccessLog(),
		StreamIdleTimeout: "0s", // don't reap sparse long-lived outbound streams
		UpgradeConfigs:    []envoyUpgradeConfig{{UpgradeType: "CONNECT"}},
		HTTPFilters:       httpFilters,
		RouteConfig: &envoyRouteConfig{
			VirtualHosts: []envoyVirtualHost{
				{
					Name:    "local_service",
					Domains: []string{"*"},
					Routes: []envoyRoute{
						// CONNECT match must come first: handles HTTPS tunneling.
						// Without this, CONNECT requests don't match prefix "/" and get 404.
						{
							Match: envoyRouteMatch{ConnectMatcher: &envoyConnectMatcher{}},
							Route: &envoyRouteAction{
								Cluster: dfpClusterName,
								UpgradeConfigs: []envoyUpgradeConfig{
									{UpgradeType: "CONNECT", ConnectConfig: &envoyConnectConfig{}},
								},
							},
						},
						// Prefix match handles plain HTTP requests. Timeout "0s"
						// disables Envoy's 15s default so long-lived plain-HTTP
						// outbound streams aren't truncated (CONNECT tunnels are
						// unaffected by the default, but disabling is harmless there).
						{
							Match: envoyRouteMatch{Prefix: "/"},
							Route: &envoyRouteAction{Cluster: dfpClusterName, Timeout: "0s"},
						},
					},
				},
			},
		},
	}

	return envoyListener{
		Name: fmt.Sprintf("%s-egress", spec.WorkloadName),
		Address: envoyAddress{
			SocketAddress: envoySocketAddress{
				Address:   "0.0.0.0",
				PortValue: 3128,
			},
		},
		FilterChains: []envoyFilterChain{
			{
				Filters: []envoyNetworkFilter{
					{
						Name:        "envoy.filters.network.http_connection_manager",
						TypedConfig: hcm,
					},
				},
			},
		},
	}
}

// buildEgressHTTPFilters constructs the ordered list of HTTP filters for the
// egress HCM. The client rule and the gateway deny rules (when
// !spec.AllowDockerGateway) are placed first so they are evaluated before the
// allowlist.
func buildEgressHTTPFilters(spec proxySpec) []envoyHTTPFilter {
	// The workload reaches its egress proxy over its internal network only, so
	// refuse every other client before any other rule.
	filters := []envoyHTTPFilter{{
		Name:        "envoy.filters.http.rbac",
		TypedConfig: buildWorkloadClientRBAC(spec.InternalSubnets),
	}}

	if !spec.AllowDockerGateway {
		filters = append(filters, envoyHTTPFilter{
			Name:        "envoy.filters.http.rbac",
			TypedConfig: buildGatewayDenyRBAC(spec.GatewayIPs),
		})
	}

	filters = append(filters,
		envoyHTTPFilter{
			Name:        "envoy.filters.http.rbac",
			TypedConfig: buildAllowlistRBAC(spec),
		},
		envoyHTTPFilter{
			Name: "envoy.filters.http.dynamic_forward_proxy",
			TypedConfig: &envoyDFPFilter{
				Type:           typeDFPFilter,
				DNSCacheConfig: buildDFPDNSCache(spec),
			},
		},
		envoyHTTPFilter{
			Name:        "envoy.filters.http.router",
			TypedConfig: &envoyRouter{Type: typeRouter},
		},
	)

	return filters
}

// buildWorkloadClientRBAC builds the egress RBAC ALLOW filter that admits
// only clients whose socket address (direct_remote_ip, which no header can
// set) is on the workload's internal network, where the workload reaches its
// proxy. Any other client, such as another workload's container on the shared
// external network, could otherwise use this proxy to reach this workload's
// MCP container directly, or relay through its policy.
func buildWorkloadClientRBAC(workloadSubnets []netip.Prefix) *envoyHTTPRBAC {
	workload := make([]envoyPrincipal, len(workloadSubnets))
	for i, subnet := range workloadSubnets {
		workload[i] = envoyPrincipal{DirectRemoteIP: &envoyCIDRRange{
			AddressPrefix: subnet.Addr().String(), PrefixLen: subnet.Bits(),
		}}
	}
	return &envoyHTTPRBAC{
		Type: typeHTTPRBAC,
		Rules: envoyRBACRules{
			Action: "ALLOW",
			Policies: map[string]envoyRBACPolicy{
				workloadPolicy: {Permissions: []envoyPermission{{Any: ptr.To(true)}}, Principals: workload},
			},
		},
	}
}

// buildIngressTokenRBAC builds the ingress RBAC ALLOW filter that admits only
// requests with the deployment's ingress token, which only the proxy runner
// sends. The published port is bound to 127.0.0.1 only, but containers on the
// shared external network reach the container port directly, and on Docker
// Desktop, Podman machine and Lima the host aliases forward to the host
// loopback. The virtual host strips the header before the MCP server.
func buildIngressTokenRBAC(ingressToken string) *envoyHTTPRBAC {
	return &envoyHTTPRBAC{
		Type: typeHTTPRBAC,
		Rules: envoyRBACRules{
			Action: "ALLOW",
			Policies: map[string]envoyRBACPolicy{
				runnerPolicy: {
					Permissions: []envoyPermission{{Header: &envoyHeaderMatcher{
						Name:        strings.ToLower(runtime.IngressTokenHeader),
						StringMatch: &envoyStringMatch{Exact: ingressToken},
					}}},
					Principals: []envoyPrincipal{{Any: true}},
				},
			},
		},
	}
}

// buildGatewayDenyRBAC builds an RBAC DENY filter that blocks the Docker bridge
// gateway — both the resolved gateway IP and the Docker-internal hostnames —
// matched on the :authority header. This filter must precede the allowlist.
//
// Matching is on :authority (not destination_ip): for a forward proxy the RBAC
// destination_ip resolves to Envoy's own listener socket, not the proxied
// target, so an L3 CIDR rule never matches the upstream. The forward-proxy
// target is carried in :authority for both plain HTTP and HTTPS CONNECT, so
// authority matching — including the gateway IP literal — is what actually
// blocks it (mirroring Squid's `dst`/`dstdomain` denies).
func buildGatewayDenyRBAC(gatewayIPs []netip.Addr) *envoyHTTPRBAC {
	return &envoyHTTPRBAC{
		Type: typeHTTPRBAC,
		Rules: envoyRBACRules{
			Action: "DENY",
			Policies: map[string]envoyRBACPolicy{
				"gateway": {
					Permissions: gatewayAuthorityPermissions(gatewayIPs),
					Principals:  []envoyPrincipal{{Any: true}},
				},
			},
		},
	}
}

// gatewayAuthorityPermissions matches the protected Docker/Podman host IPs
// and shared host aliases on the :authority header.
// Matches are anchored, case-insensitive, and tolerate an optional port; IPv6
// includes every legal compressed, expanded, and dotted-suffix representation.
// Shared by the deny path (gateway blocked)
// and the allow path (--allow-docker-gateway).
func gatewayAuthorityPermissions(gatewayIPs []netip.Addr) []envoyPermission {
	patterns := make([]string, 0, len(gatewayIPs)+len(hostGatewayNames))
	for _, gateway := range gatewayIPs {
		patterns = append(patterns, gatewayAuthorityRegexes(gateway)...)
	}
	for _, hostname := range hostGatewayNames {
		patterns = append(patterns, hostMatchRegex(hostname))
	}
	rules := make([]envoyPermission, 0, len(patterns))
	for _, re := range patterns {
		rules = append(rules, envoyPermission{
			Header: &envoyHeaderMatcher{
				Name:        ":authority",
				StringMatch: &envoyStringMatch{SafeRegex: &envoySafeRegex{Regex: re}},
			},
		})
	}
	return []envoyPermission{{OrRules: &envoyOrRules{Rules: rules}}}
}

func gatewayAuthorityRegexes(addr netip.Addr) []string {
	addr = addr.Unmap()
	if addr.Is4() {
		return append([]string{hostMatchRegex(addr.String())}, ipv4MappedAuthorityRegexes(addr.As4())...)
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
	bytes := addr.As16()
	words := make([]uint16, 8)
	for i := range words {
		words[i] = uint16(bytes[2*i])<<8 | uint16(bytes[2*i+1])
	}
	patterns := ipv6TextPatterns(words, "")
	dotted := strings.Join([]string{
		strconv.Itoa(int(bytes[12])), strconv.Itoa(int(bytes[13])),
		strconv.Itoa(int(bytes[14])), strconv.Itoa(int(bytes[15])),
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

// buildAllowlistRBAC builds an RBAC ALLOW filter encoding the outbound
// allowlist. An empty Policies map is Envoy's deny-all under ALLOW action.
func buildAllowlistRBAC(spec proxySpec) *envoyHTTPRBAC {
	return &envoyHTTPRBAC{
		Type: typeHTTPRBAC,
		Rules: envoyRBACRules{
			Action:   "ALLOW",
			Policies: buildAllowlistPolicies(spec),
		},
	}
}

// buildAllowlistPolicies returns the policy map for the egress RBAC ALLOW
// filter. An empty map (deny-all) is returned when:
//   - spec.Permissions is nil
//   - spec.Permissions.Outbound is nil
//
// InsecureAllowAll produces a single wildcard policy. Each AllowHost entry
// becomes a policy matching the :authority header via hostMatchRegex (Squid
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
func buildAllowlistPolicies(spec proxySpec) map[string]envoyRBACPolicy {
	policies := make(map[string]envoyRBACPolicy)

	// --allow-docker-gateway: grant the gateway explicitly (see doc comment).
	// Harmless under InsecureAllowAll (allow-all already covers it).
	if spec.AllowDockerGateway {
		policies["gateway"] = envoyRBACPolicy{
			Permissions: gatewayAuthorityPermissions(spec.GatewayIPs),
			Principals:  []envoyPrincipal{{Any: true}},
		}
	}

	if spec.Permissions == nil || spec.Permissions.Outbound == nil {
		return policies
	}
	out := spec.Permissions.Outbound
	if out.InsecureAllowAll {
		policies["allow-all"] = envoyRBACPolicy{
			Permissions: []envoyPermission{{Any: ptr.To(true)}},
			Principals:  []envoyPrincipal{{Any: true}},
		}
		return policies
	}
	if len(out.AllowHost) == 0 && len(out.AllowPort) > 0 {
		// AllowPort only — any host, but only on the listed ports.
		// Use a single regex so both the explicit-port ("host:80") and the
		// bare-hostname ("host", implying port 80) forms are handled correctly.
		policies["any-host-allowed-ports"] = envoyRBACPolicy{
			Permissions: []envoyPermission{{
				Header: &envoyHeaderMatcher{
					Name:        ":authority",
					StringMatch: &envoyStringMatch{SafeRegex: &envoySafeRegex{Regex: anyHostPortRegex(out.AllowPort)}},
				},
			}},
			Principals: []envoyPrincipal{{Any: true}},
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
			regex = hostPortMatchRegex(host, out.AllowPort)
		} else {
			// AllowHost only — any port permitted.
			regex = hostMatchRegex(host)
		}
		policies[host] = envoyRBACPolicy{
			Permissions: []envoyPermission{{
				Header: &envoyHeaderMatcher{
					Name:        ":authority",
					StringMatch: &envoyStringMatch{SafeRegex: &envoySafeRegex{Regex: regex}},
				},
			}},
			Principals: []envoyPrincipal{{Any: true}},
		}
	}
	return policies
}

// portGroupRegex builds the ":(?:port1|port2|…)" alternation for a list of
// allowed ports. Returns (group, includes80) where includes80 indicates whether
// port 80 is present (caller uses this to decide whether the port suffix is
// optional). Shared by hostPortMatchRegex and anyHostPortRegex.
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
// :authority regex — without any trailing port group. It mirrors hostMatchRegex
// semantics: leading dot / *. = subdomain wildcard, optional trailing dot.
// Shared by hostPortMatchRegex and hostMatchRegex.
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

// hostPortMatchRegex builds a single anchored RE2 pattern that encodes both a
// host allowlist entry and a port allowlist, so that AllowHost+AllowPort can be
// expressed as one safe_regex permission rather than AND-ing two separate matchers.
//
// Port 80 is treated as the HTTP default: when 80 is in the ports list the port
// suffix is optional, so a bare "example.com" authority (plain HTTP) is permitted
// alongside "example.com:80". For all other ports the port suffix is required.
//
// The host portion mirrors hostMatchRegex semantics (leading dot / *. = subdomain
// wildcard, case-insensitive, optional trailing dot, no port in the base pattern).
func hostPortMatchRegex(host string, ports []int) string {
	portGroup, includes80 := portGroupRegex(ports)
	hostPattern := hostBasePattern(host)
	if includes80 {
		// Port is optional: bare "example.com" counts as port 80.
		return `(?i)` + hostPattern + `\.?(` + portGroup + `)?`
	}
	// Port is required: bare hostname is not accepted.
	return `(?i)` + hostPattern + `\.?` + portGroup
}

// anyHostPortRegex builds a regex matching any hostname on the given ports.
// When port 80 is in the list the port suffix is optional (bare hostname implies
// port 80 for plain HTTP). For other ports the port suffix is required.
//
// [^:]+ matches any hostname without an explicit port; IPv6 bracket addresses
// (which contain colons) are outside the supported scope for this proxy backend.
func anyHostPortRegex(ports []int) string {
	portGroup, includes80 := portGroupRegex(ports)
	if includes80 {
		return `(?i)[^:]+(` + portGroup + `)?`
	}
	return `(?i)[^:]+` + portGroup
}

// hostMatchRegex builds an anchored, case-insensitive RE2 pattern that matches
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
func hostMatchRegex(host string) string {
	pattern := hostBasePattern(host)
	// (?i) case-insensitive (hostnames are); \.? tolerates a trailing-dot FQDN
	// ("host.docker.internal." resolves identically and would otherwise bypass a
	// deny); (:[0-9]+)? optional port.
	return `(?i)` + pattern + `\.?(:[0-9]+)?`
}

// buildEgressCluster returns the dynamic_forward_proxy cluster required by the
// egress listener's route config.
func buildEgressCluster(spec proxySpec) envoyCluster {
	return envoyCluster{
		Name:           dfpClusterName,
		ConnectTimeout: "10s",
		LbPolicy:       "CLUSTER_PROVIDED",
		ClusterType: &envoyClusterType{
			Name: "envoy.clusters.dynamic_forward_proxy",
			TypedConfig: &envoyDFPClusterConfig{
				Type:           typeDFPCluster,
				DNSCacheConfig: buildDFPDNSCache(spec),
			},
		},
	}
}

// buildIngressListener builds the Envoy listener config for inbound (ingress)
// traffic. It binds on 0.0.0.0:hostPort inside the container so that Docker's
// port forwarding (host:127.0.0.1:<hostPort> → container:<hostPort>) can reach
// it; the container-side address must be 0.0.0.0 or Docker's bridge forwarding
// cannot deliver traffic to the listener.
//
// The host-side HostIP:"127.0.0.1" only limits who can reach the listener from
// the host. Every container on the shared external network can reach the
// container port directly, and on Docker Desktop, Podman machine and Lima the
// host aliases forward to the host loopback. An RBAC filter
// (buildIngressTokenRBAC) therefore refuses every request without the
// deployment's ingress token, which only the local proxy runner sends.
//
// The virtual host domain is always "*" (see ingressDomains).
func buildIngressListener(spec proxySpec, hostPort int) envoyListener {
	domains := ingressDomains(spec)

	hcm := &envoyHCM{
		Type:       typeHCM,
		StatPrefix: "ingress_http",
		AccessLog:  stdoutAccessLog(),
		// Disable the idle timer so a sparse-but-open SSE stream isn't reaped.
		StreamIdleTimeout: "0s",
		LocalReplyConfig:  ingressRefusedReplyConfig(),
		HTTPFilters: []envoyHTTPFilter{
			{
				Name:        "envoy.filters.http.rbac",
				TypedConfig: buildIngressTokenRBAC(spec.IngressToken),
			},
			{
				Name:        "envoy.filters.http.router",
				TypedConfig: &envoyRouter{Type: typeRouter},
			},
		},
		RouteConfig: &envoyRouteConfig{
			VirtualHosts: []envoyVirtualHost{
				{
					Name:    "ingress_service",
					Domains: domains,
					// The MCP server never sees the runner's ingress token.
					RequestHeadersToRemove: []string{strings.ToLower(runtime.IngressTokenHeader)},
					// Only the ingress's own refusals carry the marker.
					ResponseHeadersToRemove: []string{strings.ToLower(runtime.IngressRefusedHeader)},
					Routes: []envoyRoute{
						{
							Match: envoyRouteMatch{Prefix: "/"},
							// Timeout "0s" disables Envoy's 15s default total-response
							// cap, which would otherwise truncate SSE / streamable-http
							// MCP streams. This is the primary transport path.
							Route: &envoyRouteAction{Cluster: ingressClusterName, Timeout: "0s"},
						},
					},
				},
			},
		},
	}

	return envoyListener{
		Name: fmt.Sprintf("%s-ingress", spec.WorkloadName),
		Address: envoyAddress{
			SocketAddress: envoySocketAddress{
				Address:   "0.0.0.0", // must be 0.0.0.0; Docker port forwarding targets the bridge IP, not container loopback
				PortValue: hostPort,
			},
		},
		FilterChains: []envoyFilterChain{
			{
				Filters: []envoyNetworkFilter{
					{
						Name:        "envoy.filters.network.http_connection_manager",
						TypedConfig: hcm,
					},
				},
			},
		},
	}
}

// ingressDomains returns the virtual host domain list for the ingress listener.
// Always returns a wildcard: the Inbound.AllowHost list contains bare hostnames
// (e.g. "localhost", "127.0.0.1") but the transparent proxy sends a Host header
// with a port suffix ("127.0.0.1:22354"), which Envoy would not match against
// a bare hostname. Like the Squid ingress, the Envoy ingress therefore checks
// no Host header. A Host check would not keep other workloads out anyway,
// since they choose the header; the ingress token in buildIngressTokenRBAC
// does that.
func ingressDomains(_ proxySpec) []string {
	return []string{"*"}
}

// buildIngressCluster returns the STRICT_DNS upstream cluster for the ingress
// listener, pointing at spec.WorkloadName:spec.UpstreamPort.
func buildIngressCluster(spec proxySpec) envoyCluster {
	// Prefer the resolved upstream IP (no DNS dependency); fall back to the
	// workload name. See proxySpec.UpstreamHost.
	upstreamHost := spec.UpstreamHost
	if upstreamHost == "" {
		upstreamHost = spec.WorkloadName
	}
	return envoyCluster{
		Name:            ingressClusterName,
		ConnectTimeout:  "10s",
		Type:            "STRICT_DNS",
		DnsLookupFamily: "V4_ONLY",
		LoadAssignment: &envoyLoadAssignment{
			ClusterName: ingressClusterName,
			Endpoints: []envoyEndpoint{
				{
					LBEndpoints: []envoyLBEndpoint{
						{
							Endpoint: envoyEndpointAddress{
								Address: envoyAddress{
									SocketAddress: envoySocketAddress{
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

// writeEnvoyBootstrap marshals b to JSON and writes it with
// writeIngressConfig, since it holds the deployment's ingress token. The file
// must outlive this call, because the Envoy container bind-mounts it
// read-only; the caller removes it if setup fails afterward.
func writeEnvoyBootstrap(b envoyBootstrap) (string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("failed to marshal envoy bootstrap: %w", err)
	}
	return writeIngressConfig("envoy.json", string(data))
}

// ── envoyProxy ────────────────────────────────────────────────────────────────

// envoyProxy implements networkProxy using Envoy as the proxy backend.
// It creates a single Envoy container that handles both egress (forward proxy
// on :3128) and ingress (reverse proxy) as separate listeners, reducing aux
// container count from 3 (Squid: egress + ingress + dns) to 2 (Envoy: combined
// + dns).
type envoyProxy struct {
	client *Client
}

// SetupEgress implements networkProxy for the Envoy backend.
//
// Only the egress proxy env vars are returned here — no container is created
// yet. Container creation is deferred to SetupIngress (which runs after
// createMcpContainer) so that the MCP container's hostname is resolvable the
// moment the Envoy STRICT_DNS ingress cluster first probes it. Creating Envoy
// before the MCP container caused the ingress cluster to cache a negative DNS
// response on Linux Docker Engine, preventing the server from ever becoming
// ready within the readiness window (see #5922).
func (*envoyProxy) SetupEgress(_ context.Context, spec proxySpec) (egressResult, error) {
	egressContainerName := fmt.Sprintf("%s-egress", spec.WorkloadName)
	return egressResult{EnvVars: addEgressEnvVars(nil, egressContainerName)}, nil
}

// SetupIngress implements networkProxy for the Envoy backend.
//
// Creates the Envoy container after the MCP container exists, with both the
// egress forward-proxy listener and (for non-stdio transports) the ingress
// reverse-proxy listener. Running after createMcpContainer ensures the
// STRICT_DNS upstream cluster resolves the MCP hostname on the first probe,
// avoiding the Linux Docker Engine readiness failure described in #5922.
func (e *envoyProxy) SetupIngress(ctx context.Context, spec proxySpec, _ egressResult) (int, error) {
	// The container is named <name>-egress (not <name>-proxy or similar) to
	// preserve parity with the Squid backend: addEgressEnvVars and the suffix-
	// based cleanup loop both key off this name.
	egressContainerName := fmt.Sprintf("%s-egress", spec.WorkloadName)

	bootstrap := envoyBootstrap{
		StaticResources: envoyStaticResources{
			Listeners: []envoyListener{buildEgressListener(spec)},
			Clusters:  []envoyCluster{buildEgressCluster(spec)},
		},
	}

	var ingressPort int
	if spec.TransportType != "stdio" && spec.UpstreamPort > 0 {
		if err := validateIngressToken(spec.IngressToken); err != nil {
			return 0, err
		}
		// A random port avoids every same-image workload racing to bind the
		// same preferred port when starting concurrently (see #6063).
		port, err := networking.FindOrUsePort(0)
		if err != nil {
			return 0, fmt.Errorf("failed to find ingress port: %w", err)
		}
		ingressPort = port
		bootstrap.StaticResources.Listeners = append(
			bootstrap.StaticResources.Listeners,
			buildIngressListener(spec, ingressPort),
		)
		bootstrap.StaticResources.Clusters = append(
			bootstrap.StaticResources.Clusters,
			buildIngressCluster(spec),
		)
	}

	configPath, err := writeEnvoyBootstrap(bootstrap)
	if err != nil {
		return 0, err
	}
	success := false
	defer func() {
		if !success {
			removeIngressConfig(configPath)
		}
	}()

	envoyImage := getEnvoyImage()
	//nolint:gosec // G706: envoy image name from config
	slog.Debug("setting up envoy container", "name", egressContainerName, "image", envoyImage)

	if err := e.client.imageManager.PullImage(ctx, envoyImage); err != nil {
		exists, inspectErr := e.client.imageManager.ImageExists(ctx, envoyImage)
		if inspectErr != nil || !exists {
			return 0, fmt.Errorf("failed to pull envoy image: %w", err)
		}
		//nolint:gosec // G706: envoy image name from config
		slog.Debug("envoy image exists locally, continuing despite pull failure", "image", envoyImage)
	}

	envoyLabels := map[string]string{}
	lb.AddStandardLabels(envoyLabels, egressContainerName, egressContainerName, "stdio", 80)
	envoyLabels[ToolhiveAuxiliaryWorkloadLabel] = LabelValueTrue

	containerConfig := &container.Config{
		Image:  envoyImage,
		Cmd:    []string{"-c", "/etc/envoy/envoy.json"},
		Labels: envoyLabels,
	}

	mounts := []runtime.Mount{
		{Source: configPath, Target: "/etc/envoy/envoy.json", ReadOnly: true},
	}

	var exposedPorts map[string]struct{}
	var portBindings map[string][]runtime.PortBinding
	if ingressPort > 0 {
		portStr := strconv.Itoa(ingressPort)
		portKey := portStr + "/tcp"
		exposedPorts = map[string]struct{}{portKey: {}}
		portBindings = map[string][]runtime.PortBinding{
			portKey: {{HostIP: "127.0.0.1", HostPort: portStr}},
		}
	}

	hostConfig := &container.HostConfig{
		Mounts:      convertMounts(mounts),
		NetworkMode: container.NetworkMode("bridge"),
		SecurityOpt: []string{"label:disable"},
		CapDrop:     []string{"ALL"},
		RestartPolicy: container.RestartPolicy{
			Name: "unless-stopped",
		},
	}
	if portBindings != nil {
		if err := setupPortBindings(hostConfig, portBindings); err != nil {
			return 0, fmt.Errorf("failed to setup port bindings: %w", err)
		}
	}
	if err := setupExposedPorts(containerConfig, exposedPorts); err != nil {
		return 0, fmt.Errorf("failed to setup exposed ports: %w", err)
	}

	if _, err := e.client.createContainer(ctx, egressContainerName, containerConfig, hostConfig, spec.Endpoints); err != nil {
		return 0, fmt.Errorf("failed to create envoy container: %w", err)
	}

	success = true
	return ingressPort, nil
}
