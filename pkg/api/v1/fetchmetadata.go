// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"log/slog"
	"net/http"
	"strings"
)

// rejectCrossSiteFetch refuses a request that a browser reports, through the
// Sec-Fetch-Site fetch-metadata header, as coming from a page other than this
// server's own origin. It guards GET routes that start an outbound fetch of a
// caller-chosen reference (the skill and plugin content previews), so that a
// foreign web page cannot make the server pull from a registry or git host it
// names (GHSA-g3h2-7q8p-c2jv).
//
// GET needs its own check: a cross-site <img> or link navigation carries no
// Origin header, so the API's Origin middleware lets it through, and
// enforceJSONContentType only covers requests that carry a body. Browsers add
// Sec-Fetch-Site, including on those requests, but only when the request URL is
// potentially trustworthy: HTTPS, "localhost", or a loopback IP literal
// (127.0.0.0/8, ::1). A page cannot forge or remove the header. A plain-HTTP
// request to any other host, such as a LAN address, 0.0.0.0 or the IPv4-mapped
// [::ffff:127.0.0.1], carries no Sec-Fetch-Site at all and falls into the
// "no header" case below.
//
// Allowed: no header (every non-browser client: the CLI, ToolHive Studio's
// main process, curl, SDKs), "same-origin" and "none" (a URL the user typed or
// bookmarked). Refused with 403: "cross-site", "same-site" (a site ignores the
// port, so a page on another localhost port is same-site) and any unknown value.
//
// This check depends on the API's Host check (hostGuard in pkg/api), which runs
// first. By default it admits only "localhost" and loopback IP literals that
// are not IPv4-mapped, which are exactly the plain-HTTP names a browser sends
// Sec-Fetch-Site to. It also means "same-origin", which only says the page's
// scheme, host and port match the request URL, refers to a page this API
// served, such as the Swagger UI.
//
// What this does NOT solve:
//   - Browsers that predate fetch metadata (Safari before 16.4, Firefox before
//     90) send neither the header nor Origin on these requests, and are not
//     refused here.
//   - A plain-HTTP name the operator admits with --host or --allowed-origins
//     (a LAN address, 0.0.0.0, a DNS name) gets no Sec-Fetch-Site, so a
//     cross-site GET to the API under that name is not refused here.
func rejectCrossSiteFetch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		site := r.Header.Get("Sec-Fetch-Site")
		switch strings.ToLower(site) {
		case "", "same-origin", "none":
			next.ServeHTTP(w, r)
			return
		}
		// A request-shape rejection, logged at WARN on purpose as the
		// operator-visible signal (matches the Origin middleware).
		slog.Warn("rejecting cross-site request to a fetch-triggering endpoint",
			"sec_fetch_site", site,
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
		)
		http.Error(w, "cross-site request refused", http.StatusForbidden)
	})
}
