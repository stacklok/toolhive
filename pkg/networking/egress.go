// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"strings"

	"github.com/stacklok/toolhive-core/permissions"
)

// AnyHostWarning is logged at WARN when a network-isolated workload's
// permission profile allows any host. It is shared by the config build and
// deploy paths so the wording cannot drift.
const AnyHostWarning = "the permission profile allows any host, so the workload can reach private networks " +
	"(LAN, VPN and other private addresses) through its egress proxy, which refuses only loopback, link-local, " +
	"cloud metadata and the container runtime's own networks; list the hosts the workload needs in allow_host " +
	"to limit it"

// AllowsAnyHost reports whether a network-isolated workload's egress proxy lets
// it reach any host under these network permissions: insecure_allow_all, or
// allow_port without allow_host. An outbound section with neither hosts nor
// ports denies everything on both proxy backends, so it does not count. A nil
// profile is not counted here either: the Squid backend treats it as
// allow-all, the Envoy backend as deny-all, so callers that know the backend
// decide that case.
func AllowsAnyHost(network *permissions.NetworkPermissions) bool {
	if network == nil || network.Outbound == nil {
		return false
	}
	out := network.Outbound
	return out.InsecureAllowAll || (len(out.AllowHost) == 0 && len(out.AllowPort) > 0)
}

// IsWildcardHost reports whether an allow_host entry matches subdomains
// (".example.com" or "*.example.com") rather than one name or IP literal.
func IsWildcardHost(host string) bool {
	return strings.HasPrefix(host, ".") || strings.HasPrefix(host, "*.")
}
