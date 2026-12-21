// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package origin provides HTTP middleware that enforces MCP Origin header
// validation (DNS-rebinding protection) per MCP 2025-11-25 §"Security Warning"
// (https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#security-warning).
//
// When the Origin header is present on an inbound request, it MUST exactly
// match one of the configured allowed origins. Otherwise the middleware
// responds with HTTP 403 and a JSON-RPC error body. Requests without an
// Origin header (typical for non-browser clients) are permitted through.
//
// NewBrowserGuard is a stricter variant for loopback HTTP surfaces that have
// no cross-origin browser clients (the management API and the LLM proxy).
package origin

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stacklok/toolhive/pkg/transport/types"
)

const (
	// MiddlewareType is the type identifier registered in the middleware factory map.
	MiddlewareType = "origin"

	// jsonRPCCodeInvalidRequest is the JSON-RPC 2.0 error code for an invalid
	// request. We reuse it for rejected Origin values because the request is
	// not well-formed from the server's security policy perspective.
	jsonRPCCodeInvalidRequest int64 = -32600

	// forbiddenBodyFallback is returned if JSON marshalling of the error body
	// fails (should never happen with simple map types).
	forbiddenBodyFallback = `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Origin not allowed"}}`
)

// MiddlewareParams holds the parameters for the origin middleware factory.
type MiddlewareParams struct {
	// AllowedOrigins is the exact-match allowlist of acceptable Origin values.
	// An empty list disables the middleware (requests pass through unchanged).
	AllowedOrigins []string `json:"allowed_origins"`
}

// FactoryMiddleware wraps origin-validation as a factory-pattern middleware.
type FactoryMiddleware struct {
	handler types.MiddlewareFunction
}

// Handler returns the middleware function used by the proxy.
func (m *FactoryMiddleware) Handler() types.MiddlewareFunction {
	return m.handler
}

// Close releases any resources held by the middleware.
func (*FactoryMiddleware) Close() error {
	return nil
}

// CreateMiddleware is the factory function registered in
// runner.GetSupportedMiddlewareFactories.
//
// If params.AllowedOrigins is empty the factory still registers a pass-through
// handler so the middleware slot is occupied, but logs at Warn level to make
// the security-disabled state visible in operator logs. Callers that want to
// avoid registration entirely should skip calling this factory (see
// pkg/runner.prependOriginMiddleware).
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
	var params MiddlewareParams
	if err := json.Unmarshal(config.Parameters, &params); err != nil {
		return fmt.Errorf("failed to unmarshal origin middleware parameters: %w", err)
	}

	if len(params.AllowedOrigins) == 0 {
		slog.Warn("origin middleware registered with empty allowlist; Origin validation disabled")
	}

	handler := NewHandler(params.AllowedOrigins)
	runner.AddMiddleware(MiddlewareType, &FactoryMiddleware{handler: handler})
	return nil
}

// NewHandler returns a middleware function that enforces Origin header
// validation against the provided allowlist. It is the single entry point used
// by both the factory path (CreateMiddleware) and callers that build their
// middleware chain directly (e.g. `thv proxy`).
//
// What this solves: DNS-rebinding protection per MCP 2025-11-25 §"Security
// Warning" — requests whose Origin header is present and not in allowedOrigins
// receive HTTP 403 with a JSON-RPC error body.
//
// What this does NOT solve: CORS, CSRF token validation, authentication, or
// Origin-header injection via trusted reverse proxies (the caller's reverse
// proxy must deduplicate Origin headers upstream).
//
// An empty allowedOrigins slice produces a pass-through handler — the caller
// is responsible for deciding whether that is acceptable (e.g. when bind is
// loopback-only and the caller derived an allowlist via ResolveAllowedOrigins).
//
// Matching rules: exact match on byte representation except that the scheme
// and host portions of the Origin value are lowercased (RFC 6454 §4: scheme
// and host are ASCII-case-insensitive). Configured allowlist entries are
// canonicalized once at construction time.
func NewHandler(allowedOrigins []string) types.MiddlewareFunction {
	if len(allowedOrigins) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return newOriginHandler(allowedOrigins, false)
}

// NewBrowserGuard returns a stricter variant of NewHandler for HTTP surfaces
// that no cross-origin web page should drive: the `thv serve` management API
// and the LLM proxy. Unlike NewHandler:
//
//   - an empty allowedOrigins rejects every request that carries an Origin
//     header, instead of passing everything through;
//   - a request without an Origin header is rejected when its Sec-Fetch-Site
//     header is "cross-site" or "same-site". Browsers omit Origin on no-cors
//     GETs (<img>, <script>, fetch with mode "no-cors"), but send
//     Sec-Fetch-Site to loopback and HTTPS origins.
//
// Requests with neither header (curl, SDKs, the CLI) pass this guard, as do
// same-origin requests and typed-URL navigations (Sec-Fetch-Site
// "same-origin" / "none"). It does not stop DNS rebinding, where the page is
// same-origin with the server; callers pair it with a Host-header check, which
// non-browser clients must pass too (thv serve refuses a Host it is not
// served as, whatever the client).
func NewBrowserGuard(allowedOrigins []string) types.MiddlewareFunction {
	return newOriginHandler(allowedOrigins, true)
}

func newOriginHandler(allowedOrigins []string, strict bool) types.MiddlewareFunction {

	// Build a set for O(1) lookups. Entries are canonicalized so that
	// case-variant Origin values (RFC 6454 §4 makes scheme + host case-
	// insensitive) match predictably. Preserve the sorted list for logging.
	allowedSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowedSet[canonicalizeOrigin(o)] = struct{}{}
	}
	slog.Debug("origin middleware configured",
		"allowed_origin_count", len(allowedSet),
		"allowed_origins", slices.Sorted(maps.Keys(allowedSet)),
	)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Reject requests with multiple Origin headers outright — the
			// Fetch spec defines Origin as a single-value header and browsers
			// never legitimately send more than one. Splitting / merging at an
			// upstream proxy is the only way this fires.
			if values := r.Header.Values("Origin"); len(values) > 1 {
				slog.Warn("rejecting request with multiple Origin headers",
					"count", len(values),
					"method", r.Method,
					"path", r.URL.Path,
					"remote", r.RemoteAddr,
				)
				writeForbidden(w)
				return
			}

			origin := r.Header.Get("Origin")
			if origin == "" {
				// MCP spec §"Security Warning" only mandates validation when
				// the header is present. Non-browser clients (stdio bridges,
				// SDK clients) typically omit Origin entirely.
				if strict && isCrossSiteFetch(r) {
					slog.Warn("rejecting cross-site browser request without Origin",
						"sec_fetch_site", r.Header.Get("Sec-Fetch-Site"),
						"method", r.Method,
						"path", r.URL.Path,
						"remote", r.RemoteAddr,
					)
					writeForbidden(w)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if _, ok := allowedSet[canonicalizeOrigin(origin)]; !ok {
				slog.Warn("rejecting request with disallowed Origin",
					"origin", origin,
					"method", r.Method,
					"path", r.URL.Path,
					"remote", r.RemoteAddr,
				)
				writeForbidden(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// isCrossSiteFetch reports whether the browser marked the request as sent from
// another site. "same-site" is included because other ports on localhost are
// the same site, and a local dev server is not a trusted client.
func isCrossSiteFetch(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	return strings.EqualFold(site, "cross-site") || strings.EqualFold(site, "same-site")
}

// ValidateOrigin reports whether raw is a usable allowlist entry: an http or
// https serialized origin, scheme://host[:port], with no userinfo, query,
// fragment or path other than a single "/". "null" and "*" are refused: the
// allowlist is exact-match, so neither would do what it looks like. It lets a
// caller fail loudly on an entry that would otherwise never match.
func ValidateOrigin(raw string) error {
	const want = "want scheme://host[:port], for example https://toolhive.example.com"
	switch raw {
	case "":
		return fmt.Errorf("empty origin; %s", want)
	case "null", "*":
		return fmt.Errorf("%q is not supported; list each origin explicitly", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("not a URL: %w; %s", err, want)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "http" && scheme != "https":
		return fmt.Errorf("scheme must be http or https; %s", want)
	case u.Hostname() == "":
		return fmt.Errorf("missing host; %s", want)
	case u.User != nil:
		return fmt.Errorf("must not contain userinfo; %s", want)
	case u.Path != "" && u.Path != "/", u.RawQuery != "", u.Fragment != "", u.ForceQuery:
		return fmt.Errorf("must not contain a path, query or fragment; %s", want)
	}
	return nil
}

// canonicalizeOrigin normalizes an Origin value for exact-match comparison.
// It parses the value with net/url.Parse and rebuilds it as
// "scheme://host[:port]" with the scheme and host lowercased (RFC 6454 §4
// makes both ASCII-case-insensitive) and the port preserved verbatim. Using
// the standard parser handles IPv6 bracket literals, percent-encoding, and the
// host/port split correctly instead of hand-rolling them.
//
// Per RFC 6454 §6, a serialized origin has no userinfo, path, query, or
// fragment. Any input that carries userinfo (e.g. "https://user:pass@host"),
// or that net/url cannot parse, or that lacks a scheme or host, is returned
// with a "\x00invalid:" sentinel prefix so it can never collide with a
// legitimate allowlist entry. This makes such values fail closed: a malformed
// configured entry will not match anything, and a malformed request Origin
// will not match the allowlist.
func canonicalizeOrigin(raw string) string {
	if raw == "" {
		return raw
	}
	const invalid = "\x00invalid:" // sentinel that no real Origin can produce
	u, err := url.Parse(raw)
	if err != nil {
		return invalid + raw
	}
	// A serialized origin (RFC 6454 §6) carries no userinfo and must have both
	// a scheme and a host. Reject anything else to avoid ambiguous matches.
	if u.Scheme == "" || u.Host == "" || u.User != nil {
		return invalid + raw
	}
	scheme := strings.ToLower(u.Scheme)
	// u.Hostname() strips IPv6 brackets and the port; u.Port() returns the port
	// (possibly empty). Re-add brackets for IPv6 literals (those containing ":").
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// ResolveAllowedOrigins picks the effective Origin allowlist for a proxy
// listener. Resolution order:
//  1. If explicit is non-empty, use it verbatim.
//  2. Otherwise, if host is a loopback IP or the string "localhost", and port
//     is valid, return loopback-only defaults
//     (http://localhost:PORT, http://127.0.0.1:PORT, http://[::1]:PORT).
//  3. Otherwise, return nil — operators exposing the proxy publicly must
//     configure an explicit allowlist.
//
// Shared by the runner middleware-config helper (pkg/runner) and the
// standalone `thv proxy` command to keep the default-derivation logic in one
// place; exported because the `thv proxy` call site is outside the runner
// package and cannot reach an internal helper.
//
// What this does NOT solve: it does not validate that `explicit` entries are
// well-formed Origin values. Callers that pass operator-supplied slices must
// rely on the middleware's canonical matching to either accept or reject
// malformed entries at request time (they will simply fail to match).
func ResolveAllowedOrigins(host string, port int, explicit []string) []string {
	if len(explicit) > 0 {
		return explicit
	}
	if port <= 0 {
		return nil
	}
	if !isLoopbackHost(host) {
		return nil
	}
	return []string{
		fmt.Sprintf("http://localhost:%d", port),
		fmt.Sprintf("http://127.0.0.1:%d", port),
		fmt.Sprintf("http://[::1]:%d", port),
	}
}

// isLoopbackHost reports whether host refers to a loopback address. Accepts
// the literal string "localhost" plus any IP literal that net.ParseIP
// classifies as loopback (e.g. 127.0.0.0/8, ::1). IPv6 is currently rejected
// by cmd/thv/app/run.go:ValidateAndNormaliseHostFlag; this helper nevertheless
// handles it so future IPv6 support does not silently lose default Origin
// protection.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	// Strip bracket form for IPv6 literals: "[::1]" → "::1".
	trimmed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// writeForbidden emits a 403 response with a JSON-RPC error body. The "id"
// key is omitted: this rejection happens on the Origin header alone, before
// any JSON-RPC body is parsed, so there is no incoming id to echo. MCP
// narrows base JSON-RPC 2.0 here -- schema/2025-11-25 types the error
// response id as optional, string|number (no null), so an absent id must be
// encoded by omitting the key, never as "id":null.
func writeForbidden(w http.ResponseWriter) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    jsonRPCCodeInvalidRequest,
			"message": "Origin not allowed",
		},
	})
	if err != nil {
		// Marshal of a static map should never fail; fall back to a literal.
		body = []byte(forbiddenBodyFallback)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	//nolint:gosec // G104: writing a static JSON error response to an HTTP client
	_, _ = w.Write(body)
}
