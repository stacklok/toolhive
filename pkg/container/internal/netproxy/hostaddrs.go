// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package netproxy

import (
	"fmt"
	"net"
	"net/netip"
)

// HostInterfaceAddrs returns the addresses of this host's own network
// interfaces, which egress proxies refuse alongside runtime gateways unless
// --allow-docker-gateway is set: a workload whose profile allows any host
// could otherwise reach host services bound to 0.0.0.0 or to a LAN or VPN
// address. It is a snapshot taken at deployment and reflects the interfaces of
// the machine ToolHive runs on.
func HostInterfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list host interface addresses: %w", err)
	}
	return ProtectedInterfaceAddrs(addrs), nil
}

// ProtectedInterfaceAddrs converts interface addresses to the form the egress
// proxy policy uses. Loopback, unspecified, and link-local addresses are left
// out because the egress proxy refuses those ranges anyway; multicast addresses
// are skipped because they are never a TCP destination.
func ProtectedInterfaceAddrs(addrs []net.Addr) []netip.Addr {
	var result []netip.Addr
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() ||
			addr.IsMulticast() || addr.IsLinkLocalMulticast() {
			continue
		}
		result = append(result, addr)
	}
	return result
}
