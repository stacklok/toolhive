// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"net/netip"

	"github.com/moby/moby/api/types/network"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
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

func (s proxySpec) toNetProxySpec() netproxy.Spec {
	return netproxy.Spec{
		WorkloadName:       s.WorkloadName,
		UpstreamHost:       s.UpstreamHost,
		Permissions:        s.Permissions,
		AllowDockerGateway: s.AllowDockerGateway,
		GatewayIPs:         s.GatewayIPs,
		BridgeSubnets:      s.BridgeSubnets,
		InternalSubnets:    s.InternalSubnets,
		IngressToken:       s.IngressToken,
		UpstreamPort:       s.UpstreamPort,
	}
}

var refusedDestinations = netproxy.RefusedDestinations

const (
	squidNilProfileAllowsAll = netproxy.SquidNilProfileAllowsAll
	envoyNilProfileAllowsAll = netproxy.EnvoyNilProfileAllowsAll
)

func (s proxySpec) allowsAnyHost(nilAllowsAll bool) bool {
	return s.toNetProxySpec().AllowsAnyHost(nilAllowsAll)
}

//nolint:unparam // delegates to netproxy.Spec.BlockedDestinations; envoy callers live in netproxy
func (s proxySpec) blockedDestinations(nilAllowsAll bool) []netip.Prefix {
	return s.toNetProxySpec().BlockedDestinations(nilAllowsAll)
}

func excludeAddrs(prefixes []netip.Prefix, addrs []netip.Addr) []netip.Prefix {
	return netproxy.ExcludeAddrs(prefixes, addrs)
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
// "squid" selects the default squid-based proxy; "envoy" selects the Envoy
// proxy. Any other value returns an error so misconfiguration is caught at
// startup.
func newNetworkProxy(c *Client) (networkProxy, error) {
	backend, err := netproxy.SelectedBackend()
	if err != nil {
		return nil, err
	}
	switch backend {
	case netproxy.BackendEnvoy:
		return &envoyProxy{client: c}, nil
	default:
		return &squidProxy{client: c}, nil
	}
}

// Compile-time assertion that squidProxy satisfies networkProxy.
var _ networkProxy = (*squidProxy)(nil)

// Compile-time assertion that envoyProxy satisfies networkProxy.
var _ networkProxy = (*envoyProxy)(nil)
