// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// hostGuard rejects requests whose Host header names a host the API is not
// served as. It is the DNS-rebinding defence (GHSA-5rmv-vp45-994h): a page on
// attacker.example that rebinds its name to the API's address is same-origin
// with the API, so its GETs carry no Origin header and pass the Origin check,
// but the browser still sends Host: attacker.example.
//
// Accepted host names (case-insensitive, port and one trailing dot ignored, so
// "localhost." matches "localhost"):
//   - "localhost";
//   - any IP literal: a browser only sends an IP Host when the page itself was
//     loaded from that IP and port, which is this server;
//   - bindHost, the --host value;
//   - the host of each --allowed-origins entry, which is how an operator admits
//     another DNS name (a reverse proxy, a compose or Kubernetes service name).
//
// A request without a Host header passes. Browsers always send one, so a
// rebinding page cannot produce it; HTTP/1.0 health checkers (HAProxy's
// default httpchk, for example) send none. Go's server already answers 400 to
// an HTTP/1.1 request without Host.
//
// What this does NOT solve: Host spoofing by non-browser clients, which can
// already reach the API directly.
func hostGuard(bindHost string, allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := map[string]struct{}{"localhost": {}}
	if bindHost != "" {
		allowed[normalizeHostname(bindHost)] = struct{}{}
	}
	for _, o := range allowedOrigins {
		if u, err := url.Parse(o); err == nil && u.Hostname() != "" {
			allowed[normalizeHostname(u.Hostname())] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := hostnameFromHostHeader(r.Host)
			if r.Host == "" || net.ParseIP(name) != nil {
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
// trailing dot, the fully qualified form of the same name.
func normalizeHostname(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
