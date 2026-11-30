// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package cors provides HTTP middleware that answers browser CORS preflight
// requests and decorates actual responses for the MCP proxy endpoint.
//
// CORS here is strictly opt-in and DERIVED FROM the operator's existing
// `--allowed-origins` allowlist — there is no separate flag. An Origin is
// granted CORS treatment only if it is already a member of the effective
// Origin allowlist (resolved by origin.ResolveAllowedOrigins), so CORS can
// never widen the surface that Origin validation (DNS-rebind protection per
// MCP 2025-11-25 §"Security Warning") already permits. The two read the same
// list by construction, and this middleware canonicalizes Origins with
// origin.CanonicalizeOrigin so matching is byte-for-byte identical to the
// validator's.
//
// This middleware is placed OUTSIDE (before) the origin-validation middleware
// so a genuine preflight — which carries an Origin a browser forbids script
// from reading until the preflight succeeds — is answered here before the
// validator would reject the OPTIONS request with 403. Only a genuine
// preflight (OPTIONS carrying Access-Control-Request-Method) is short-circuited;
// every other request, including a bare OPTIONS, passes through untouched.
package cors

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/stacklok/toolhive/pkg/transport/middleware/origin"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

const (
	// MiddlewareType is the type identifier registered in the middleware factory map.
	MiddlewareType = "cors"

	// headerOrigin is the request header naming the browser origin.
	headerOrigin = "Origin"
	// headerACRM is the preflight header naming the method the real request
	// will use. Its presence is what distinguishes a genuine CORS preflight
	// from any other OPTIONS request.
	headerACRM = "Access-Control-Request-Method"

	headerAllowOrigin      = "Access-Control-Allow-Origin"
	headerAllowMethods     = "Access-Control-Allow-Methods"
	headerAllowHeaders     = "Access-Control-Allow-Headers"
	headerAllowCredentials = "Access-Control-Allow-Credentials"
	headerExposeHeaders    = "Access-Control-Expose-Headers"
	headerMaxAge           = "Access-Control-Max-Age"
	headerVary             = "Vary"

	// allowMethods advertises the HTTP methods the streamable-HTTP MCP proxy
	// serves on /mcp: POST for JSON-RPC messages, GET for the standalone SSE
	// stream, DELETE for session termination, plus OPTIONS for preflight.
	allowMethods = "GET, POST, DELETE, OPTIONS"

	// allowHeaders lists the request headers a browser MCP client may send.
	// Alongside the standard CORS trio it includes the modern MCP transport
	// headers (Mcp-Session-Id, Mcp-Protocol-Version) and Last-Event-ID, which
	// SSE clients send to resume a broken stream.
	allowHeaders = "Content-Type, Authorization, Accept, " +
		"Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID"

	// exposeHeaders lists the response headers a browser MCP client must be
	// able to read via script. Mcp-Session-Id carries the server-minted
	// session, Mcp-Protocol-Version the negotiated revision, and
	// WWW-Authenticate the OAuth challenge an unauthenticated client needs to
	// begin the auth flow (otherwise the browser hides it from fetch).
	exposeHeaders = "Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate"

	// maxAge lets the browser cache the preflight result for 24 hours, matching
	// the RFC-9728 discovery handler (pkg/auth/token.go).
	maxAge = "86400"
)

// MiddlewareParams holds the parameters for the cors middleware factory.
type MiddlewareParams struct {
	// AllowedOrigins is the exact-match allowlist an Origin must appear in to
	// receive CORS treatment. It is the same list fed to the origin validator.
	// An empty list disables the middleware (requests pass through unchanged).
	AllowedOrigins []string `json:"allowed_origins"`
}

// FactoryMiddleware wraps CORS handling as a factory-pattern middleware.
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
// runner.GetSupportedMiddlewareFactories. An empty allowlist registers a
// pass-through handler so the middleware slot is occupied; CORS is simply
// inactive, which is the correct default when no browser origin is trusted.
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
	var params MiddlewareParams
	if err := json.Unmarshal(config.Parameters, &params); err != nil {
		return fmt.Errorf("failed to unmarshal cors middleware parameters: %w", err)
	}

	if len(params.AllowedOrigins) == 0 {
		slog.Debug("cors middleware registered with empty allowlist; CORS responses disabled")
	}

	handler := NewHandler(params.AllowedOrigins)
	runner.AddMiddleware(MiddlewareType, &FactoryMiddleware{handler: handler})
	return nil
}

// NewHandler returns a middleware function that answers CORS preflight requests
// and decorates actual responses for Origins present in allowedOrigins. It is
// the single entry point used by both the factory path (CreateMiddleware) and
// callers that build their middleware chain directly (e.g. `thv proxy`).
//
// Behavior:
//   - An empty allowedOrigins slice produces a pass-through handler.
//   - For a request whose Origin is NOT in the allowlist, nothing is emitted and
//     the request passes through unchanged — exactly as before this middleware
//     existed. A genuine preflight from such an origin falls through to the
//     origin validator, which returns 403.
//   - For a genuine preflight (OPTIONS + Access-Control-Request-Method) from an
//     allowed Origin, it writes the full preflight response (204) and returns,
//     short-circuiting the chain so the validator never sees the OPTIONS.
//   - For any other request from an allowed Origin, it adds Access-Control-
//     Allow-Origin, the expose-headers list and a Vary: Origin to the eventual
//     response (only if an upstream handler has not already set them — see
//     corsResponseWriter) and passes the request through.
//
// Matching uses origin.CanonicalizeOrigin so an Origin this handler treats as
// allowed is, by construction, one the origin validator also accepts.
func NewHandler(allowedOrigins []string) types.MiddlewareFunction {
	if len(allowedOrigins) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}

	allowedSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowedSet[origin.CanonicalizeOrigin(o)] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqOrigin := r.Header.Get(headerOrigin)
			allowed := false
			if reqOrigin != "" {
				_, allowed = allowedSet[origin.CanonicalizeOrigin(reqOrigin)]
			}

			// Only a genuine preflight — OPTIONS carrying the preflight-only
			// Access-Control-Request-Method header — is a candidate for
			// short-circuiting. A bare OPTIONS (or any other method) is not.
			isPreflight := r.Method == http.MethodOptions && r.Header.Get(headerACRM) != ""

			if !allowed {
				// Origin absent or untrusted: emit nothing, behave as before.
				// A preflight from here falls through to the origin validator.
				next.ServeHTTP(w, r)
				return
			}

			if isPreflight {
				writePreflight(w.Header(), reqOrigin)
				w.WriteHeader(http.StatusNoContent)
				return
			}

			// Actual request from an allowed origin: decorate the eventual
			// response, deferring to any CORS headers an upstream handler set.
			next.ServeHTTP(&corsResponseWriter{ResponseWriter: w, allowOrigin: reqOrigin}, r)
		})
	}
}

// writePreflight sets the headers for a successful preflight response. We own
// this response entirely — the request is never forwarded to a backend — so
// there are no upstream headers to reconcile with here.
func writePreflight(h http.Header, reqOrigin string) {
	addVaryOrigin(h)
	h.Set(headerAllowOrigin, reqOrigin)
	h.Set(headerAllowMethods, allowMethods)
	h.Set(headerAllowHeaders, allowHeaders)
	h.Set(headerAllowCredentials, "true")
	h.Set(headerExposeHeaders, exposeHeaders)
	h.Set(headerMaxAge, maxAge)
}

// addVaryOrigin appends "Origin" to the Vary header unless it is already
// listed, so shared caches never serve a response decorated for one origin to
// a request from another. It uses Add semantics to preserve any Vary value an
// upstream handler already set (e.g. "Accept-Encoding").
func addVaryOrigin(h http.Header) {
	for _, v := range h.Values(headerVary) {
		if v == headerOrigin || v == "*" {
			return
		}
	}
	h.Add(headerVary, headerOrigin)
}

// corsResponseWriter injects the actual-request CORS headers at the moment the
// status line is committed, rather than before next.ServeHTTP runs. This is
// what reconciles with CORS headers an upstream handler or a reverse-proxied
// backend may already have set: a reverse proxy copies backend response headers
// into w before it calls WriteHeader, so by deferring to that point we can set
// Access-Control-Allow-Origin only when it is still absent and avoid emitting a
// second, conflicting value.
//
// It implements http.Flusher directly (not via Unwrap) because the streamable
// SSE path type-asserts the ResponseWriter to http.Flusher; a wrapper that did
// not satisfy that assertion would break streaming.
type corsResponseWriter struct {
	http.ResponseWriter
	allowOrigin string
	once        sync.Once
}

// ensureCORSHeaders adds the actual-request CORS headers exactly once, and only
// for header names an upstream handler has not already set.
func (w *corsResponseWriter) ensureCORSHeaders() {
	w.once.Do(func() {
		h := w.Header()
		if h.Get(headerAllowOrigin) != "" {
			// An upstream handler or backend already set CORS headers; leave
			// its policy intact rather than double-setting a conflicting value.
			return
		}
		addVaryOrigin(h)
		h.Set(headerAllowOrigin, w.allowOrigin)
		h.Set(headerAllowCredentials, "true")
		if h.Get(headerExposeHeaders) == "" {
			h.Set(headerExposeHeaders, exposeHeaders)
		}
	})
}

func (w *corsResponseWriter) WriteHeader(statusCode int) {
	w.ensureCORSHeaders()
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *corsResponseWriter) Write(b []byte) (int, error) {
	w.ensureCORSHeaders()
	return w.ResponseWriter.Write(b)
}

// Flush implements http.Flusher so SSE responses can stream through the
// wrapper. It commits the CORS headers first, since the first flush locks in
// the response header block.
func (w *corsResponseWriter) Flush() {
	w.ensureCORSHeaders()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (w *corsResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
