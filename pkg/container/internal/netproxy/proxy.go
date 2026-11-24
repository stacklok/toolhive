// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package netproxy provides runtime-agnostic network proxy configuration
// builders (Squid and Envoy) shared across local container runtimes.
package netproxy

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	// AuxiliaryWorkloadLabel marks helper containers (egress/ingress/dns proxies)
	// that should be excluded from normal workload listings.
	AuxiliaryWorkloadLabel = "toolhive-auxiliary-workload"

	// LabelValueTrue is the string value for boolean true labels.
	LabelValueTrue = "true"

	// BackendSquid selects the Squid egress/ingress proxy backend.
	BackendSquid = "squid"

	// BackendEnvoy selects the Envoy egress/ingress proxy backend.
	BackendEnvoy = "envoy"

	// DefaultSquidImage is the default container image used for Squid proxies.
	DefaultSquidImage = "ghcr.io/stacklok/toolhive/egress-proxy:latest"

	// DefaultEnvoyImage is pinned by tag+digest for supply-chain integrity.
	// TOOLHIVE_ENVOY_IMAGE overrides must use Envoy v1.39+ with DFP
	// resolved_address_filter support.
	DefaultEnvoyImage = "envoyproxy/envoy:distroless-v1.39.1@sha256:eb2c01c13125d1629637cb4e4cce7207009fb7cc2c8027f9742758549d15b6f4"

	// PodmanGatewayHostname is Podman's host-gateway alias.
	PodmanGatewayHostname = "host.containers.internal"

	// DockerGatewayHostname is Docker's primary host-gateway alias.
	DockerGatewayHostname = "host.docker.internal"

	// DockerAltGatewayHostname is Docker's alternate host-gateway alias.
	DockerAltGatewayHostname = "gateway.docker.internal"
)

// HostGatewayNames lists the container-runtime host-gateway aliases blocked by
// default in egress proxies to prevent unintended host access.
var HostGatewayNames = [...]string{
	DockerGatewayHostname,
	DockerAltGatewayHostname,
	PodmanGatewayHostname,
}

// Spec contains the runtime-agnostic parameters needed to generate egress and
// ingress proxy configurations for an isolated workload.
type Spec struct {
	// WorkloadName is the base name of the MCP container (e.g. "myserver").
	WorkloadName string
	// UpstreamHost is the address the ingress reverse proxy connects to for the
	// MCP container. It is typically the container's resolved IP on the internal
	// network (not its name) so the ingress proxy has no DNS dependency: under
	// concurrent startup the container's DNS record can lag, and a hostname-based
	// Squid cache_peer caches the failed lookup and never recovers within the
	// readiness window (see #6063). Empty falls back to WorkloadName.
	UpstreamHost string
	// Permissions holds the network permission profile governing allowed
	// outbound and inbound traffic.
	Permissions *permissions.NetworkPermissions
	// AllowDockerGateway explicitly allows container host gateway IPs and
	// aliases on any port, replacing the default deny rules, and lifts the
	// refusal of BridgeSubnets (see BlockedDestinations).
	AllowDockerGateway bool
	// GatewayIPs is the canonical set of host/bridge gateway addresses to block
	// (or allow when AllowDockerGateway is true).
	GatewayIPs []netip.Addr
	// BridgeSubnets are the subnets of every bridge/vmnet network of the
	// container runtime (for example toolhive-external, workloads' internal
	// networks, and the default bridge), snapshotted with GatewayIPs.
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
}

// RefusedDestinations are addresses no workload has a reason to reach through
// its egress proxy: the proxy's own host, link-local addresses and the cloud
// provider services on fixed addresses that hand out instance or task
// credentials. LAN, VPN and other private ranges are not in the list.
var RefusedDestinations = []netip.Prefix{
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
	SquidNilProfileAllowsAll = true
	EnvoyNilProfileAllowsAll = false
)

// AllowsAnyHost reports whether the profile lets the workload reach any host
// (see networking.AllowsAnyHost). nilAllowsAll says how the backend treats a
// nil profile.
func (s Spec) AllowsAnyHost(nilAllowsAll bool) bool {
	return (nilAllowsAll && s.Permissions == nil) || networking.AllowsAnyHost(s.Permissions)
}

// WildcardHosts splits the profile's allow_host entries into subdomain
// wildcards (".example.com", "*.example.com") and exact names or IP literals.
func (s Spec) WildcardHosts() (wildcard, exact []string) {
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

// BlockedDestinations returns the addresses the egress proxy refuses before
// any allow rule: RefusedDestinations and, unless AllowDockerGateway, the
// runtime's bridge subnets, which hold the other containers. They apply to
// every request under a profile that allows any host, and to requests matched
// by a wildcard allow_host entry (whose subdomains anyone can point at any
// address); exact names and IP literals in allow_host are not affected, since
// naming a host is the decision to allow it. The backend applies the list to
// the right requests. The container host gateways are handled separately, since
// they are refused under every profile unless AllowDockerGateway.
func (s Spec) BlockedDestinations(nilAllowsAll bool) []netip.Prefix {
	if wildcard, _ := s.WildcardHosts(); !s.AllowsAnyHost(nilAllowsAll) && len(wildcard) == 0 {
		return nil
	}
	if s.AllowDockerGateway {
		return RefusedDestinations
	}
	return append(slices.Clone(RefusedDestinations), s.BridgeSubnets...)
}

// ExcludeAddrs returns prefixes with each address in addrs removed, splitting
// a prefix that holds one into the prefixes that cover the rest of it.
func ExcludeAddrs(prefixes []netip.Prefix, addrs []netip.Addr) []netip.Prefix {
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

// SelectedBackend reads TOOLHIVE_NETWORK_PROXY and returns the canonical
// backend name ("squid" or "envoy"). An empty value defaults to "squid".
func SelectedBackend() (string, error) {
	val := os.Getenv("TOOLHIVE_NETWORK_PROXY")
	switch val {
	case "", BackendSquid:
		return BackendSquid, nil
	case BackendEnvoy:
		return BackendEnvoy, nil
	default:
		return "", fmt.Errorf("unknown TOOLHIVE_NETWORK_PROXY value %q: supported values are \"squid\" and \"envoy\"", val)
	}
}

// GetSquidImage returns the configured Squid proxy image, respecting
// TOOLHIVE_EGRESS_IMAGE.
func GetSquidImage() string {
	if egressImage := os.Getenv("TOOLHIVE_EGRESS_IMAGE"); egressImage != "" {
		return egressImage
	}
	return DefaultSquidImage
}

// GetEnvoyImage returns the configured Envoy proxy image, respecting
// TOOLHIVE_ENVOY_IMAGE.
func GetEnvoyImage() string {
	if img := os.Getenv("TOOLHIVE_ENVOY_IMAGE"); img != "" {
		return img
	}
	return DefaultEnvoyImage
}

// AddEgressEnvVars returns a new map containing all entries from envVars plus
// the HTTP_PROXY/HTTPS_PROXY/NO_PROXY variables pointing at proxyHost:3128.
// The caller's map is never mutated.
func AddEgressEnvVars(envVars map[string]string, proxyHost string) map[string]string {
	egressHost := "http://" + net.JoinHostPort(proxyHost, "3128")
	result := maps.Clone(envVars)
	if result == nil {
		result = make(map[string]string)
	}
	result["HTTP_PROXY"] = egressHost
	result["HTTPS_PROXY"] = egressHost
	result["http_proxy"] = egressHost
	result["https_proxy"] = egressHost
	result["NO_PROXY"] = "localhost,127.0.0.1,::1"
	result["no_proxy"] = "localhost,127.0.0.1,::1"
	return result
}

// MergeEnvVars returns a new map containing all entries from base with all
// entries from extra added (extra values overwrite base on conflict). Neither
// input map is mutated.
func MergeEnvVars(base, extra map[string]string) map[string]string {
	result := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		result[k] = v
	}
	for k, v := range extra {
		result[k] = v
	}
	return result
}
