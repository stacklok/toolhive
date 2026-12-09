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
// enforceJSONContentType only covers requests that carry a body. Sec-Fetch-Site
// is set by the browser on every request, including those, and a page cannot
// forge or remove it.
//
// Allowed: no header (every non-browser client: the CLI, ToolHive Studio's
// main process, curl, SDKs), "same-origin" (a page served by this API, such as
// the Swagger UI) and "none" (a URL the user typed or bookmarked). Refused with
// 403: "cross-site", "same-site" (a site ignores the port, so a page on another
// localhost port is same-site) and any unknown value.
//
// What this does NOT solve: browsers that predate fetch metadata (Safari
// before 16.4, Firefox before 90) send neither the header nor Origin on these
// requests, and are not refused here.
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
