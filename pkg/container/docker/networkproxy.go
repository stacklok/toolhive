// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/moby/moby/api/types/network"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/networking"
)

// networkProxy is the single enforcement point for outbound allowlisting,
// docker-gateway blocking, and inbound reverse-proxying for isolated workloads.
//
// What it enables: all egress and ingress proxy containers are created through
// this interface, ensuring a consistent policy-enforcement seam that can be
// swapped at startup via TOOLHIVE_NETWORK_PROXY.
//
// What it does NOT solve: non-cooperative egress is contained by the
// Internal:true network blackhole created by createNetwork, not by this proxy.
// True L3/L4 traffic interception is a separate Phase 2 concern and is not
// addressed here.
type networkProxy interface {
	// SetupEgress provisions egress enforcement BEFORE the MCP container is
	// created and returns the environment variables to inject into the workload
	// (HTTP_PROXY etc.).
	//
	// Squid creates its egress container here. The Envoy backend creates no
	// container in SetupEgress — it returns only env vars — and defers all
	// container creation (both egress and ingress listeners, one container) to
	// SetupIngress so the STRICT_DNS ingress cluster can resolve the MCP hostname
	// on its first probe.
	//
	// It must run before createMcpContainer so the returned env vars land in the
	// workload's environment.
	SetupEgress(ctx context.Context, spec proxySpec) (egressResult, error)

	// SetupIngress creates the ingress proxy AFTER the MCP container exists and
	// returns the host-side ingress port (0 for stdio / UpstreamPort==0).
	//
	// Squid creates its ingress container here. The Envoy backend creates its
	// single dual-listener container here (both egress forward-proxy and ingress
	// reverse-proxy listeners). Running after createMcpContainer ensures the MCP
	// container's hostname resolves on first probe, avoiding a cached negative DNS
	// lookup that would leave the ingress permanently unable to reach the upstream.
	//
	// It must run after createMcpContainer.
	SetupIngress(ctx context.Context, spec proxySpec, egress egressResult) (int, error)
}

// proxySpec contains all the parameters needed to set up proxy containers for
// an isolated workload.
type proxySpec struct {
	// WorkloadName is the base name of the MCP container (e.g. "myserver").
	WorkloadName string
	// UpstreamHost is the address the ingress reverse proxy connects to for the
	// MCP container. It is the container's resolved IP on the internal network
	// (not its name) so the ingress proxy has no DNS dependency: under
	// concurrent startup the container's DNS record can lag, and a hostname-based
	// Squid cache_peer caches the failed lookup and never recovers within the
	// readiness window (see #6063). Empty falls back to WorkloadName.
	UpstreamHost string
	// Permissions holds the network permission profile from the workload's
	// permission profile, governing what outbound traffic is allowed.
	Permissions *permissions.NetworkPermissions
	// AllowDockerGateway explicitly allows Docker/Podman host IPs and aliases
	// on any port, replacing the default deny rules, and lifts the refusal of
	// BridgeSubnets (see blockedDestinations).
	AllowDockerGateway bool
	// GatewayIPs is the canonical set of bridge gateways, runtime host-alias
	// addresses and the host's own interface addresses (see hostInterfaceAddrs).
	GatewayIPs []netip.Addr
	// BridgeSubnets are the subnets of every bridge network of the container
	// runtime (toolhive-external, the workloads' internal networks, the
	// default bridge), snapshotted with GatewayIPs.
	BridgeSubnets []netip.Prefix
	// InternalSubnets are the subnets of the workload's internal network. The
	// egress proxy admits clients only from them, where the workload is, so
	// that no other container can use the proxy to reach the workload's MCP
	// container or relay through its policy.
	InternalSubnets []netip.Prefix
	// IngressToken is the per-deployment secret the ingress requires in
	// runtime.IngressTokenHeader on every request and strips before the MCP
	// server (see runtime.DeployWorkloadOptions.IngressToken). Never log it.
	IngressToken string
	// TransportType is the MCP transport in use (e.g. "stdio", "sse",
	// "streamable-http"). A value of "stdio" suppresses ingress proxy creation.
	TransportType string
	// UpstreamPort is the container port the MCP server listens on. Ignored
	// when TransportType is "stdio" or the value is 0.
	UpstreamPort int
	// AttachStdio controls whether the proxy containers attach stdio streams.
	AttachStdio bool
	// Endpoints is the set of network endpoints the proxy containers should
	// join, keyed by network name.
	Endpoints map[string]*network.EndpointSettings
}

// refusedDestinations are addresses no workload has a reason to reach through
// its egress proxy: the proxy's own host, link-local addresses and the cloud
// provider services on fixed addresses that hand out instance or task
// credentials. LAN, VPN and other private ranges are not in the list.
var refusedDestinations = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),   // "this network"; 0.0.0.0 reaches the proxy's own host
	netip.MustParsePrefix("127.0.0.0/8"), // loopback
	// Link-local, as a whole: instance metadata at 169.254.169.254 (AWS, Azure,
	// GCP and others), ECS task credentials at 169.254.170.2, the EKS Pod
	// Identity agent at 169.254.170.23. Nothing on a LAN legitimately lives here.
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer
	netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud metadata
	netip.MustParsePrefix("::/128"),             // unspecified
	netip.MustParsePrefix("::1/128"),            // loopback
	netip.MustParsePrefix("fe80::/10"),          // link-local
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS metadata over IPv6
}

// How each backend treats a nil network profile: Squid allows everything,
// Envoy denies everything.
const (
	squidNilProfileAllowsAll = true
	envoyNilProfileAllowsAll = false
)

// allowsAnyHost reports whether the profile lets the workload reach any host
// (see networking.AllowsAnyHost). nilAllowsAll says how the backend treats a
// nil profile.
func (s proxySpec) allowsAnyHost(nilAllowsAll bool) bool {
	return (nilAllowsAll && s.Permissions == nil) || networking.AllowsAnyHost(s.Permissions)
}

// wildcardHosts splits the profile's allow_host entries into subdomain
// wildcards (".example.com", "*.example.com") and exact names or IP literals.
func (s proxySpec) wildcardHosts() (wildcard, exact []string) {
	if s.Permissions == nil || s.Permissions.Outbound == nil {
		return nil, nil
	}
	for _, host := range s.Permissions.Outbound.AllowHost {
		if networking.IsWildcardHost(host) {
			wildcard = append(wildcard, host)
		} else {
			exact = append(exact, host)
		}
	}
	return wildcard, exact
}

// blockedDestinations returns the addresses the egress proxy refuses before
// any allow rule: refusedDestinations and, unless AllowDockerGateway, the
// runtime's bridge subnets, which hold the other containers. They apply to
// every request under a profile that allows any host, and to requests matched
// by a wildcard allow_host entry (whose subdomains anyone can point at any
// address); exact names and IP literals in allow_host are not affected, since
// naming a host is the decision to allow it. The backend applies the list to
// the right requests. The Docker gateways are handled separately, since they
// are refused under every profile unless AllowDockerGateway.
func (s proxySpec) blockedDestinations(nilAllowsAll bool) []netip.Prefix {
	if wildcard, _ := s.wildcardHosts(); !s.allowsAnyHost(nilAllowsAll) && len(wildcard) == 0 {
		return nil
	}
	if s.AllowDockerGateway {
		return refusedDestinations
	}
	return append(slices.Clone(refusedDestinations), s.BridgeSubnets...)
}

// excludeAddrs returns prefixes with each address in addrs removed, splitting
// a prefix that holds one into the prefixes that cover the rest of it.
func excludeAddrs(prefixes []netip.Prefix, addrs []netip.Addr) []netip.Prefix {
	for _, addr := range addrs {
		addr = addr.Unmap()
		var kept []netip.Prefix
		for _, prefix := range prefixes {
			if !prefix.Contains(addr) {
				kept = append(kept, prefix)
				continue
			}
			// At each length below the address's, keep the half that does
			// not hold it.
			for bits := prefix.Bits(); bits < addr.BitLen(); bits++ {
				half := netip.PrefixFrom(addr, bits+1).Masked().Addr().AsSlice()
				half[bits/8] ^= 0x80 >> (bits % 8)
				sibling, _ := netip.AddrFromSlice(half)
				kept = append(kept, netip.PrefixFrom(sibling, bits+1))
			}
		}
		prefixes = kept
	}
	return prefixes
}

// egressResult is the output of a successful SetupEgress call. It is passed to
// SetupIngress so backends can carry any state set up during egress forward
// without holding per-workload state on the shared proxy.
type egressResult struct {
	// EnvVars contains environment variables that must be merged into the MCP
	// container's environment (e.g. HTTP_PROXY, HTTPS_PROXY).
	EnvVars map[string]string
}

// newNetworkProxy reads the TOOLHIVE_NETWORK_PROXY environment variable and
// returns the corresponding networkProxy implementation. An empty value or
// "squid" selects the default squid-based proxy. Any other value returns an
// error so that misconfiguration is caught at startup.
func newNetworkProxy(c *Client) (networkProxy, error) {
	val := os.Getenv("TOOLHIVE_NETWORK_PROXY")
	switch val {
	case "", "squid":
		return &squidProxy{client: c}, nil
	case "envoy":
		return &envoyProxy{client: c}, nil
	default:
		return nil, fmt.Errorf("unknown TOOLHIVE_NETWORK_PROXY value %q: supported values are \"squid\" (default), \"envoy\"", val)
	}
}

// Compile-time assertion that squidProxy satisfies networkProxy.
var _ networkProxy = (*squidProxy)(nil)

// Compile-time assertion that envoyProxy satisfies networkProxy.
var _ networkProxy = (*envoyProxy)(nil)
