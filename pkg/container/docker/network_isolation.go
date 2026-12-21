// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"

	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
)

// networkSubnets returns the IPAM subnets of the named bridge network. The
// egress proxy admits clients only from the workload's internal network, so
// this fails when the network reports no subnet rather than leave the proxy
// without that rule.
func (c *Client) networkSubnets(ctx context.Context, name string) ([]netip.Prefix, error) {
	api, err := c.bridgeNetworkAPI()
	if err != nil {
		return nil, err
	}
	inspected, err := api.NetworkInspect(ctx, name, mobyclient.NetworkInspectOptions{})
	if err != nil {
		return nil, fmt.Errorf("inspect network %s: %w", name, err)
	}
	if inspected.Network.Name != name {
		return nil, fmt.Errorf("inspect network %s returned network %q", name, inspected.Network.Name)
	}
	var subnets []netip.Prefix
	for _, config := range inspected.Network.IPAM.Config {
		if !config.Subnet.IsValid() {
			return nil, fmt.Errorf("network %s has an invalid subnet", name)
		}
		subnets = append(subnets, config.Subnet.Masked())
	}
	if len(subnets) == 0 {
		return nil, fmt.Errorf("network %s has no subnet", name)
	}
	return subnets, nil
}

func (c *Client) bridgeNetworkAPI() (bridgeNetworkAPI, error) {
	if c.bridgeAPI != nil {
		return c.bridgeAPI, nil
	}
	if c.client == nil {
		return nil, errors.New("docker client is unavailable")
	}
	return c.client, nil
}

// validateNetworkMode refuses network modes that would put a workload inside
// another ToolHive container's network namespace or on a ToolHive network.
// From there it could reach a workload's MCP container directly, without
// passing its proxy runner: "container:<id>" can share the namespace of an
// ingress sidecar, which sits on that workload's internal network, and naming
// another workload's internal network joins it. Other custom modes, including
// sharing the namespace of a container ToolHive does not manage, stay allowed.
func (c *Client) validateNetworkMode(ctx context.Context, mode string) error {
	if networking.IsBridgeMode(mode) || mode == "host" || mode == "none" {
		return nil
	}
	refuse := func(reason string) error {
		return fmt.Errorf("network mode %q is not allowed: it %s managed by ToolHive", mode, reason)
	}
	if target, ok := strings.CutPrefix(mode, "container:"); ok {
		inspected, err := c.api.ContainerInspect(ctx, target, mobyclient.ContainerInspectOptions{})
		switch {
		case errdefs.IsNotFound(err):
			return nil // the runtime reports the missing container itself
		case err != nil:
			return fmt.Errorf("inspect container %s named by network mode: %w", target, err)
		case inspected.Container.Config != nil &&
			inspected.Container.Config.Labels[lb.LabelToolHive] == lb.LabelToolHiveValue:
			return refuse("shares the network namespace of a container")
		}
		return nil
	}
	if strings.HasPrefix(mode, "toolhive-") {
		return refuse("names a network")
	}
	// The mode may also name a network by ID or by a name ToolHive labelled.
	api, err := c.bridgeNetworkAPI()
	if err != nil {
		return err
	}
	inspected, err := api.NetworkInspect(ctx, mode, mobyclient.NetworkInspectOptions{})
	switch {
	case errdefs.IsNotFound(err):
		return nil // not a network; the runtime validates the mode itself
	case err != nil:
		return fmt.Errorf("inspect network %s named by network mode: %w", mode, err)
	case strings.HasPrefix(inspected.Network.Name, "toolhive-"),
		inspected.Network.Labels[lb.LabelToolHive] == lb.LabelToolHiveValue:
		return refuse("names a network")
	}
	return nil
}

// Bridge driver options that control whether the host holds an address on a
// bridge network.
const (
	bridgeOptGatewayModeIPv4  = "com.docker.network.bridge.gateway_mode_ipv4"
	bridgeOptGatewayModeIPv6  = "com.docker.network.bridge.gateway_mode_ipv6"
	bridgeOptInhibitIPv4      = "com.docker.network.bridge.inhibit_ipv4"
	bridgeGatewayModeIsolated = "isolated"
)

// internalNetworkOptions returns the bridge driver options for a workload's
// internal network.
//
// Docker's Internal flag only stops traffic from being forwarded off the
// bridge. The host still holds the bridge's gateway address, so a workload that
// ignores the egress proxy can open a raw connection to any host service
// listening on that address or on a wildcard address. These options create the
// bridge without a host address, so the workload has no host address to reach.
// Containers on the network still reach each other, which is all the DNS,
// egress and ingress sidecars need.
//
// Gateway mode "isolated" (Docker Engine 28 and later) removes both the IPv4 and
// the IPv6 address. inhibit_ipv4 removes the IPv4 address on older engines,
// which ignore the "isolated" mode (26 and earlier) or reject it (27, see
// legacyInternalNetworkOptions).
//
// Podman gets no options: its compatibility API hands driver options to
// netavark, which does not implement these.
func internalNetworkOptions(runtimeType runtime.Type) map[string]string {
	if runtimeType == runtime.TypePodman {
		return nil
	}
	return map[string]string{
		bridgeOptGatewayModeIPv4: bridgeGatewayModeIsolated,
		bridgeOptGatewayModeIPv6: bridgeGatewayModeIsolated,
		bridgeOptInhibitIPv4:     "true",
	}
}

// legacyInternalNetworkOptions returns the internal network options for Docker
// Engine 27, which rejects gateway mode "isolated" as an invalid argument.
// inhibit_ipv4 keeps the host off the network over IPv4 only.
func legacyInternalNetworkOptions() map[string]string {
	return map[string]string{bridgeOptInhibitIPv4: "true"}
}

// bridgeHostIsolated reports whether a bridge network's driver options leave
// the host without an address on the network in the given address family.
func bridgeHostIsolated(options map[string]string, ipv6 bool) bool {
	if ipv6 {
		return options[bridgeOptGatewayModeIPv6] == bridgeGatewayModeIsolated
	}
	if options[bridgeOptGatewayModeIPv4] == bridgeGatewayModeIsolated {
		return true
	}
	inhibit, err := strconv.ParseBool(options[bridgeOptInhibitIPv4])
	return err == nil && inhibit
}

// gatewayAbsentByDesign reports whether an IPAM entry without a gateway belongs
// to an address family that the network's options keep the host off.
func gatewayAbsentByDesign(options map[string]string, subnet netip.Prefix) bool {
	if !subnet.IsValid() {
		return false
	}
	return bridgeHostIsolated(options, !subnet.Addr().Unmap().Is4())
}

// Warnings logged when an existing internal network lets the workload reach
// the host.
const (
	// warnPreFixInternalNetwork: the network was created without the isolation
	// options, for example by a ToolHive version that predates them.
	warnPreFixInternalNetwork = "existing internal network lets the workload reach host services through its gateway; " +
		"remove the workload and run it again to recreate the network"
	// warnIPv6InternalNetwork: the network was created with the Docker Engine
	// 27 fallback options and has IPv6 enabled. Running the workload again on
	// the same engine creates the same network.
	warnIPv6InternalNetwork = "existing internal network lets the workload reach host services over IPv6 " +
		"through its gateway; Docker Engine 27 and earlier cannot keep the host off IPv6, " +
		"so this stays until Docker Engine is upgraded to 28 or later and the network is recreated"
)

// warnIfInternalNetworkReachesHost logs a warning when an existing internal
// network leaves the host reachable from the workload. Docker cannot change
// driver options on an existing network, and recreating it here would break
// the stopped containers that still reference it.
func warnIfInternalNetworkReachesHost(runtimeType runtime.Type, nw network.Network) {
	if msg := internalNetworkHostWarning(runtimeType, nw); msg != "" {
		slog.Warn(msg, "network", nw.Name)
	}
}

// internalNetworkHostWarning returns the warning for an existing internal
// network that leaves the host reachable, or "" when the host is off the
// network in every address family the network uses.
func internalNetworkHostWarning(runtimeType runtime.Type, nw network.Network) string {
	switch {
	case internalNetworkOptions(runtimeType) == nil:
		return ""
	case !bridgeHostIsolated(nw.Options, false):
		return warnPreFixInternalNetwork
	case nw.EnableIPv6 && !bridgeHostIsolated(nw.Options, true):
		return warnIPv6InternalNetwork
	default:
		return ""
	}
}
