// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/stacklok/toolhive/pkg/networking"
)

// hostGuard rejects requests whose Host header names a host the API is not
// served as. It is the DNS-rebinding defence (GHSA-5rmv-vp45-994h): a page on
// attacker.example that rebinds its name to the API's address is same-origin
// with the API, so its GETs carry no Origin header and pass the Origin check,
// but the browser still sends Host: attacker.example.
//
// Accepted host names (case-insensitive, port and one trailing dot ignored, so
// "localhost." matches "localhost"):
//   - "localhost" and any loopback IP literal (127.0.0.0/8 or ::1), which name
//     this machine; networking.IsLoopbackHost decides these, so the allowed set
//     below holds only operator-configured hosts;
//   - bindHost, the --host value;
//   - the host of each --allowed-origins entry, which is how an operator admits
//     another name or address (a reverse proxy, a compose or Kubernetes service
//     name, or a LAN address the API is reached on).
//
// Any other IP literal is treated like any other name: it must be the --host
// value or come from --allowed-origins. Whether an address reaches this server
// depends on the network the browser is on, so the literal alone does not show
// that the page was served by this API.
//
// A request without a Host header passes. Browsers always send one, so a
// rebinding page cannot produce it; HTTP/1.0 health checkers (HAProxy's
// default httpchk, for example) send none. Go's server already answers 400 to
// an HTTP/1.1 request without Host.
//
// What this does NOT solve: Host spoofing by non-browser clients, which can
// already reach the API directly.
func hostGuard(bindHost string, allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{})
	if bindHost != "" {
		allowed[normalizeConfiguredHost(bindHost)] = struct{}{}
	}
	for _, o := range allowedOrigins {
		if u, err := url.Parse(o); err == nil && u.Hostname() != "" {
			allowed[normalizeConfiguredHost(u.Hostname())] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := hostnameFromHostHeader(r.Host)
			if r.Host == "" || networking.IsLoopbackHost(name) {
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := allowed[name]; ok && name != "" {
				next.ServeHTTP(w, r)
				return
			}
			// Do not suggest allowlisting r.Host verbatim: during a DNS-rebinding
			// attempt it is the attacker's name.
			slog.Warn("rejecting API request with a Host the server is not configured for "+
				"(DNS-rebinding protection); only if the API is served under this name, "+
				"add it with --allowed-origins=<scheme>://<name>[:port]",
				"host", r.Host,
				"method", r.Method,
				"path", r.URL.Path,
				"remote", r.RemoteAddr,
			)
			http.Error(w, "Host not allowed", http.StatusForbidden)
		})
	}
}

// hostnameFromHostHeader strips the port and IPv6 brackets from a Host header
// value and normalizes it for comparison.
func hostnameFromHostHeader(hostHeader string) string {
	name, _, err := net.SplitHostPort(hostHeader)
	if err != nil {
		name = strings.TrimSuffix(strings.TrimPrefix(hostHeader, "["), "]")
	}
	return normalizeHostname(name)
}

// normalizeHostname lowercases a host name and drops IPv6 brackets and one
// trailing dot, the fully qualified form of the same name. IP literals are
// rewritten in their canonical form, so "[fd00:0::1]" matches --host fd00::1.
func normalizeHostname(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if addr, err := netip.ParseAddr(name); err == nil {
		return addr.String()
	}
	return name
}

// normalizeConfiguredHost normalizes a host the operator configured (--host or
// an --allowed-origins entry). It is normalizeHostname plus two rewrites for IP
// literals: an IPv6 zone is dropped and an IPv4-mapped IPv6 address is unmapped.
// A client never sends the zone of the address it connects to in Host, so
// "--host [fe80::1%eth0]" must admit "Host: [fe80::1]". The request side keeps
// zones and mapped forms as they are, so a Host that carries either still does
// not match.
func normalizeConfiguredHost(name string) string {
	name = normalizeHostname(name)
	if addr, err := netip.ParseAddr(name); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return name
}
