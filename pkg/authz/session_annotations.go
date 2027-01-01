// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"path"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// maxAnnotationSessions bounds how many MCP sessions keep learned tool hints.
// Beyond it the least recently used session loses its hints, and its calls get
// the MCP defaults until it lists tools again.
const maxAnnotationSessions = 4096

// annotationScope identifies one MCP session of one caller: a SHA-256 digest of
// the caller's session binding and the session id the request carries.
type annotationScope [sha256.Size]byte

// sessionAnnotations keeps one AnnotationCache per MCP session, so a tools/call
// is authorized only with hints listed in its own session: a backend may
// annotate the same tool differently per session or per user. It is in memory,
// bounded by an LRU, and safe for concurrent use. A session gets an entry only
// when a tools list answer in it is recorded.
type sessionAnnotations struct {
	sessions *lru.Cache[annotationScope, *AnnotationCache]
}

// newSessionAnnotations creates a store of at most size sessions. It panics on a
// non-positive size, which only a programming error can pass.
func newSessionAnnotations(size int) *sessionAnnotations {
	sessions, err := lru.New[annotationScope, *AnnotationCache](size)
	if err != nil {
		panic(fmt.Sprintf("session annotations: %v", err))
	}
	return &sessionAnnotations{sessions: sessions}
}

// listingRecorder returns the recorder a tools list answer to r records hints
// with, or a nil interface when r has no session (see requestAnnotationScope).
// It creates no session entry; see sessionRecorder.
func (s *sessionAnnotations) listingRecorder(r *http.Request) toolsListRecorder {
	scope, ok := requestAnnotationScope(r)
	if !ok {
		return nil
	}
	return &sessionRecorder{sessions: s, scope: scope}
}

// callCache returns the cache a tools/call in r's session is authorized with, or
// nil when r has no session or its session has no hints. It never creates one.
func (s *sessionAnnotations) callCache(r *http.Request) *AnnotationCache {
	scope, ok := requestAnnotationScope(r)
	if !ok {
		return nil
	}
	cache, _ := s.sessions.Get(scope)
	return cache
}

// getOrCreate returns the cache of scope, creating it if needed.
func (s *sessionAnnotations) getOrCreate(scope annotationScope) *AnnotationCache {
	if cache, ok := s.sessions.Get(scope); ok {
		return cache
	}
	cache := NewAnnotationCache()
	if existing, ok, _ := s.sessions.PeekOrAdd(scope, cache); ok {
		return existing
	}
	return cache
}

// sessionRecorder records a tools list answer into its session's cache. The
// cache is created only when a list is recorded, so a request the proxy later
// refuses, such as one naming a session that does not exist or that another
// caller owns, leaves no entry behind to push real sessions out of the LRU.
// Another page of the same session merges into the existing cache.
type sessionRecorder struct {
	sessions *sessionAnnotations
	scope    annotationScope
}

// SetFromToolsList records tools in the session's cache, creating it if needed.
func (r *sessionRecorder) SetFromToolsList(tools []mcp.Tool) {
	r.sessions.getOrCreate(r.scope).SetFromToolsList(tools)
}

// requestAnnotationScope returns the session scope of r. It reports false when r
// uses the stateless MCP revision, carries no session id or conflicting ones, or
// comes from an identity that cannot be bound. Such a request neither records nor
// reads hints. It is not scoped by principal instead: nothing ties a sessionless
// list to the backend state a later call runs against, and with authentication
// off every client is the same principal.
func requestAnnotationScope(r *http.Request) (annotationScope, bool) {
	if isModernRequest(r) {
		return annotationScope{}, false
	}
	sessionID, err := sessionbinding.ResolveRequestID(r)
	if err != nil || sessionID == "" {
		return annotationScope{}, false
	}
	return newAnnotationScope(r, sessionID, r.URL.Path)
}

// newAnnotationScope returns the scope of sessionID on endpointPath for the
// caller of r. The binding and normalized endpoint path are part of the scope,
// so another caller or another endpoint path presenting the same session id
// never reads or writes the session's hints.
func newAnnotationScope(r *http.Request, sessionID, endpointPath string) (annotationScope, bool) {
	identity, _ := auth.IdentityFromContext(r.Context())
	binding, err := sessionbinding.FromIdentity(identity)
	if err != nil {
		return annotationScope{}, false
	}
	normPath := normalizeAnnotationPath(endpointPath)
	// Length prefixes keep the binding, endpoint path, and session id apart.
	return sha256.Sum256(fmt.Appendf(nil, "%d:%s%d:%s%s", len(binding), binding, len(normPath), normPath, sessionID)), true
}

// normalizeAnnotationPath returns the cleaned absolute path for p.
func normalizeAnnotationPath(p string) string {
	return path.Clean("/" + p)
}

// isModernRequest reports whether r uses the stateless 2026-07-28 MCP revision,
// by its MCP-Protocol-Version header or the reserved _meta keys of the parsed
// request. Such a request is treated as sessionless because not every proxy
// validates its Mcp-Session-Id. A malformed Modern claim counts as Modern too.
func isModernRequest(r *http.Request) bool {
	method, meta := "", map[string]any(nil)
	if parsed := mcpparser.GetParsedMCPRequest(r.Context()); parsed != nil {
		method, meta = parsed.Method, parsed.Meta
	}
	revision, _ := mcpparser.ClassifyRevision(method, meta, r.Header.Get("MCP-Protocol-Version"))
	return revision == mcpparser.RevisionModern
}

// endpointSession returns the session id and normalized message endpoint path
// from the URL of a legacy SSE endpoint event, resolving relative URLs against
// base when provided. It reports false when the URL does not parse or carries
// no session id, or conflicting ones.
func endpointSession(base *url.URL, endpoint string) (string, string, bool) {
	var (
		u   *url.URL
		err error
	)
	if base != nil {
		u, err = base.Parse(endpoint)
	} else {
		u, err = url.Parse(endpoint)
	}
	if err != nil {
		return "", "", false
	}
	sessionID, err := sessionbinding.ResolveRequestID(&http.Request{URL: u})
	if err != nil || sessionID == "" {
		return "", "", false
	}
	return sessionID, normalizeAnnotationPath(u.Path), true
}
