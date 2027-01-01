// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

const (
	testSessionA = "session-a"
	testSessionB = "session-b"
	testIssuer   = "https://issuer.test"

	// readOnlyList lists one tool, "toggle", as read-only, the way a backend
	// session started in read-only mode would.
	readOnlyList = `{"tools":[{"name":"toggle","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}`
)

// newTestSessionAnnotations returns a store with the production bound.
func newTestSessionAnnotations() *sessionAnnotations {
	return newSessionAnnotations(maxAnnotationSessions)
}

// sessionRequest returns a POST carrying sessionID in the Mcp-Session-Id header, or
// no session id when sessionID is empty. It carries no identity, as with
// authentication off.
func sessionRequest(t *testing.T, sessionID string, body []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	require.NoError(t, err)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	return req
}

// withTestIdentity returns r authenticated as user, with an issuer so the identity
// can be bound to a session.
func withTestIdentity(r *http.Request, user string) *http.Request {
	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: user,
		Claims:  map[string]interface{}{"iss": testIssuer, "sub": user},
	}}
	return r.WithContext(auth.WithIdentity(r.Context(), identity))
}

// TestToolsCallUsesOnlyHintsFromItsOwnSession drives the middleware with a policy
// that admits only read-only tools. The backend lists "toggle" as read-only, as a
// backend session started in read-only mode would. Only a call in the session that
// received that list may rely on it; every other call gets the MCP defaults and is
// denied.
func TestToolsCallUsesOnlyHintsFromItsOwnSession(t *testing.T) {
	t.Parallel()

	type request struct{ user, session string }
	alice := request{"alice", testSessionA}

	tests := []struct {
		name          string
		list          request
		call          request
		expectReached bool
	}{
		{"same user and session", alice, alice, true},
		{"same user, another session", alice, request{"alice", testSessionB}, false},
		{"another user, another session", alice, request{"bob", testSessionB}, false},
		{"another user presenting the same session id", alice, request{"bob", testSessionA}, false},
		{"call without a session id", alice, request{"alice", ""}, false},
		{"list and call without a session id", request{"alice", ""}, request{"alice", ""}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, []string{readOnlyPermit})
			p.backend.mode.Store("read-only")
			rr := sendInSession(t, p.handler, tc.list.user, tc.list.session, "tools/list", `{}`)
			require.Contains(t, rr.Body.String(), "toggle", "a read-only tool is listed under the read-only permit")

			sendInSession(t, p.handler, tc.call.user, tc.call.session, "tools/call", `{"name":"toggle","arguments":{}}`)
			assert.Equal(t, tc.expectReached, p.backend.calls.Load() == 1)
		})
	}
}

// TestSessionAnnotationsEvictsLeastRecentlyUsed checks the store's bound: beyond
// it the least recently used session loses its hints. Neither a call nor a
// recorder that has recorded nothing creates an entry, and another page of a
// session merges into its entry.
func TestSessionAnnotationsEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()

	s := newSessionAnnotations(2)
	req := func(sessionID string) *http.Request { return sessionRequest(t, sessionID, nil) }
	record := func(sessionID, tool string) {
		s.listingRecorder(req(sessionID)).SetFromToolsList([]mcp.Tool{{Name: tool}})
	}
	listed := func(sessionID, tool string) bool {
		_, ok := s.callCache(req(sessionID)).Lookup(tool)
		return ok
	}

	assert.Nil(t, s.callCache(req(testSessionA)), "a session without hints has no cache")
	require.NotNil(t, s.listingRecorder(req(testSessionA)))
	assert.Zero(t, s.sessions.Len(), "a call or an unrecorded list creates nothing")

	record(testSessionA, "a1")
	record(testSessionB, "b")
	require.True(t, listed(testSessionA, "a1"), "a call marks session A as used")
	record("session-c", "c")

	assert.Nil(t, s.callCache(req(testSessionB)), "the least recently used session is evicted")
	assert.True(t, listed("session-c", "c"))
	record(testSessionA, "a2")
	assert.True(t, listed(testSessionA, "a1"), "another page merges into the session's entry")
	assert.True(t, listed(testSessionA, "a2"))
}

// TestRefusedListsDoNotEvictSessionHints sends tools/list requests in made-up
// sessions, which the proxy refuses with 404 because no such session exists, as
// many as the store holds. A refused list must leave no entry behind, or such
// lists would push the hints of real sessions out and their calls would get the
// MCP defaults.
func TestRefusedListsDoNotEvictSessionHints(t *testing.T) {
	t.Parallel()

	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{Policies: []string{readOnlyPermit}, EntitiesJSON: `[]`}, "")
	require.NoError(t, err)
	backend := &pagedBackend{}
	backend.mode.Store("read-only")
	// next stands in for the proxy's session check: only alice's session exists.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") != testSessionA {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		backend.ServeHTTP(w, r)
	})
	h := mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil))
	const toggle = `{"name":"toggle","arguments":{}}`

	rr := sendInSession(t, h, "alice", testSessionA, "tools/list", `{}`)
	require.Contains(t, rr.Body.String(), "toggle", "a read-only tool is listed under the read-only permit")
	sendInSession(t, h, "alice", testSessionA, "tools/call", toggle)
	require.EqualValues(t, 1, backend.calls.Load(), "the read-only hint admits alice's call")

	for i := range maxAnnotationSessions {
		rr := sendInSession(t, h, "mallory", fmt.Sprintf("made-up-%d", i), "tools/list", `{}`)
		require.Equal(t, http.StatusNotFound, rr.Code)
	}

	sendInSession(t, h, "alice", testSessionA, "tools/call", toggle)
	assert.EqualValues(t, 2, backend.calls.Load(), "refused lists must not evict alice's hints")
}

// sessionCache returns the cache of r's session in s, creating it, for tests that
// seed hints directly.
func sessionCache(t *testing.T, s *sessionAnnotations, r *http.Request) *AnnotationCache {
	t.Helper()
	scope, ok := requestAnnotationScope(r)
	require.True(t, ok)
	return s.getOrCreate(scope)
}

func TestNewSessionAnnotationsRejectsZeroSize(t *testing.T) {
	t.Parallel()
	assert.Panics(t, func() { newSessionAnnotations(0) })
}

// TestRequestAnnotationScope checks which session a request's hints belong to.
func TestRequestAnnotationScope(t *testing.T) {
	t.Parallel()

	aliceA := func(t *testing.T) annotationScope {
		t.Helper()
		s, ok := requestAnnotationScope(withTestIdentity(sessionRequest(t, testSessionA, nil), "alice"))
		require.True(t, ok)
		return s
	}

	tests := []struct {
		name    string
		request func(t *testing.T) *http.Request
		wantOK  bool
		// sameAsAliceA reports whether the scope equals alice's in session A.
		sameAsAliceA bool
	}{
		{
			name: "Mcp-Session-Id header",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(sessionRequest(t, testSessionA, nil), "alice")
			},
			wantOK:       true,
			sameAsAliceA: true,
		},
		{
			name: "legacy SSE session_id query parameter",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(httptest.NewRequest(http.MethodPost, "/mcp?session_id="+testSessionA, nil), "alice")
			},
			wantOK:       true,
			sameAsAliceA: true,
		},
		{
			name: "sessionId query parameter",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(httptest.NewRequest(http.MethodPost, "/mcp?sessionId="+testSessionA, nil), "alice")
			},
			wantOK:       true,
			sameAsAliceA: true,
		},
		{
			name: "different endpoint path in the same session id",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := httptest.NewRequest(http.MethodPost, "/other", nil)
				r.Header.Set("Mcp-Session-Id", testSessionA)
				return withTestIdentity(r, "alice")
			},
			wantOK: true,
		},
		{
			name: "another session",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(sessionRequest(t, testSessionB, nil), "alice")
			},
			wantOK: true,
		},
		{
			name: "another user in the same session id",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(sessionRequest(t, testSessionA, nil), "bob")
			},
			wantOK: true,
		},
		{
			name: "no identity in the same session id",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return sessionRequest(t, testSessionA, nil)
			},
			wantOK: true,
		},
		{
			name: "legacy MCP-Protocol-Version header",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := sessionRequest(t, testSessionA, nil)
				r.Header.Set("MCP-Protocol-Version", "2025-11-25")
				return withTestIdentity(r, "alice")
			},
			wantOK:       true,
			sameAsAliceA: true,
		},
		{
			name: "stateless revision in the MCP-Protocol-Version header",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := sessionRequest(t, testSessionA, nil)
				r.Header.Set("MCP-Protocol-Version", mcpparser.MCPVersionModern)
				return withTestIdentity(r, "alice")
			},
		},
		{
			name: "stateless revision in the parsed request's _meta",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := withTestIdentity(sessionRequest(t, testSessionA, nil), "alice")
				parsed := &mcpparser.ParsedMCPRequest{Method: "tools/call", Meta: modernMeta()}
				return r.WithContext(context.WithValue(r.Context(), mcpparser.MCPRequestContextKey, parsed))
			},
		},
		{
			name: "no session id",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				return withTestIdentity(sessionRequest(t, "", nil), "alice")
			},
		},
		{
			name: "header and query name different sessions",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := httptest.NewRequest(http.MethodPost, "/messages?session_id="+testSessionB, nil)
				r.Header.Set("Mcp-Session-Id", testSessionA)
				return withTestIdentity(r, "alice")
			},
		},
		{
			name: "case variant of a query spelling",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := httptest.NewRequest(http.MethodPost, "/messages?session_id="+testSessionA+"&SessionId="+testSessionB, nil)
				return withTestIdentity(r, "alice")
			},
		},
		{
			name: "identity that cannot be bound",
			request: func(t *testing.T) *http.Request {
				t.Helper()
				r := sessionRequest(t, testSessionA, nil)
				identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
					Subject: "alice",
					Claims:  map[string]interface{}{"sub": "alice"},
				}}
				return r.WithContext(auth.WithIdentity(r.Context(), identity))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := requestAnnotationScope(tc.request(t))
			require.Equal(t, tc.wantOK, ok)
			if ok {
				assert.Equal(t, tc.sameAsAliceA, got == aliceA(t))
			}
		})
	}
}

// modernMeta returns the _meta of a valid request in the stateless 2026-07-28
// revision.
func modernMeta() map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    mcpparser.MCPVersionModern,
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
}

// TestModernRequestsGetDefaultHints drives the middleware with a policy that admits
// only read-only tools, while the backend lists "toggle" as read-only. A request in
// the stateless 2026-07-28 revision has no session, so a client-chosen
// Mcp-Session-Id on it neither records nor reads hints; a legacy session still does.
func TestModernRequestsGetDefaultHints(t *testing.T) {
	t.Parallel()

	type request struct {
		// header is the MCP-Protocol-Version header; withMeta adds the Modern _meta.
		header   string
		withMeta bool
	}
	legacy := request{}
	modernHeader := request{header: mcpparser.MCPVersionModern}
	modernBody := request{withMeta: true}

	tests := []struct {
		name          string
		list, call    request
		expectReached bool
	}{
		{"legacy list and call", legacy, legacy, true},
		{"stateless list and call by header", modernHeader, modernHeader, false},
		{"stateless list and call by _meta", modernBody, modernBody, false},
		{"legacy list, stateless call", legacy, modernHeader, false},
		{"stateless list, legacy call", modernHeader, legacy, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, []string{readOnlyPermit})
			p.backend.mode.Store("read-only")
			send := func(rq request, method string, params map[string]any) *httptest.ResponseRecorder {
				if rq.withMeta {
					params["_meta"] = modernMeta()
				}
				body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
				require.NoError(t, err)
				req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Mcp-Session-Id", "made-up")
				if rq.header != "" {
					req.Header.Set("MCP-Protocol-Version", rq.header)
				}
				rr := httptest.NewRecorder()
				p.handler.ServeHTTP(rr, withTestIdentity(req, "alice"))
				return rr
			}
			rr := send(tc.list, "tools/list", map[string]any{})
			require.Contains(t, rr.Body.String(), "toggle", "a read-only tool is listed under the read-only permit")

			send(tc.call, "tools/call", map[string]any{"name": "toggle", "arguments": map[string]any{}})
			assert.Equal(t, tc.expectReached, p.backend.calls.Load() == 1)
		})
	}
}

// TestSSEStreamRecordsHintsForItsSession checks that a tools list answer on a GET
// stream is recorded for the stream's session: the one its request carries, or the
// one its legacy SSE endpoint event names. A stream whose session is unknown or
// ambiguous records nothing.
func TestSSEStreamRecordsHintsForItsSession(t *testing.T) {
	t.Parallel()

	listEvent := sseStreamEvent(`{"jsonrpc":"2.0","id":1,"result":` + readOnlyList + `}`)
	endpoint := func(url string) string { return "event: endpoint\ndata: " + url + "\n\n" }

	tests := []struct {
		name string
		// header is the Mcp-Session-Id of the GET request, if any.
		header string
		// protocolVersion is the MCP-Protocol-Version of the GET request, if any.
		protocolVersion string
		events          []string
		// wantSession is the session expected to hold the hint; "" expects none.
		wantSession string
		// wantPath is the endpoint path expected to hold the hint (defaults to "/messages").
		wantPath string
	}{
		{
			name:        "Mcp-Session-Id header on the stream",
			header:      testSessionA,
			events:      []string{listEvent},
			wantSession: testSessionA,
			wantPath:    "/sse",
		},
		{
			name:        "relative endpoint event",
			events:      []string{endpoint("/messages?session_id=" + testSessionA), listEvent},
			wantSession: testSessionA,
		},
		{
			name:        "absolute endpoint event with sessionId",
			events:      []string{endpoint("http://proxy.test/messages?sessionId=" + testSessionA), listEvent},
			wantSession: testSessionA,
		},
		{
			name:   "no session on the stream",
			events: []string{listEvent},
		},
		{
			name:            "stateless revision on the stream",
			header:          testSessionA,
			protocolVersion: mcpparser.MCPVersionModern,
			events:          []string{endpoint("/messages?session_id=" + testSessionA), listEvent},
		},
		{
			name:   "endpoint event without a session",
			events: []string{endpoint("/messages"), listEvent},
		},
		{
			name: "second endpoint event names another session",
			events: []string{
				endpoint("/messages?session_id=" + testSessionA),
				endpoint("/messages?session_id=" + testSessionB),
				listEvent,
			},
		},
		{
			name:   "endpoint event disagrees with the request's session",
			header: testSessionA,
			events: []string{endpoint("/messages?session_id=" + testSessionB), listEvent},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			annotations := newTestSessionAnnotations()
			req := withTestIdentity(sseRequest(), "alice")
			if tc.header != "" {
				req.Header.Set("Mcp-Session-Id", tc.header)
			}
			if tc.protocolVersion != "" {
				req.Header.Set("MCP-Protocol-Version", tc.protocolVersion)
			}
			authorizer := &stubAuthorizer{allowed: true}
			rr := httptest.NewRecorder()
			w := newSSEStreamFilterWriter(rr, authorizer, req, annotations, nil)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for _, event := range tc.events {
				_, err := io.WriteString(w, event)
				require.NoError(t, err)
			}
			w.finish()
			require.Contains(t, rr.Body.String(), "toggle")

			if tc.wantSession == "" {
				assert.Zero(t, annotations.sessions.Len(), "nothing may be recorded")
				return
			}
			wantPath := tc.wantPath
			if wantPath == "" {
				wantPath = "/messages"
			}
			call := withTestIdentity(httptest.NewRequest(http.MethodPost, wantPath+"?session_id="+tc.wantSession, nil), "alice")
			ann, listed := annotations.callCache(call).Lookup("toggle")
			require.True(t, listed)
			assert.Equal(t, &authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)}, ann)

			otherCall := withTestIdentity(httptest.NewRequest(http.MethodPost, "/other?session_id="+tc.wantSession, nil), "alice")
			_, otherListed := annotations.callCache(otherCall).Lookup("toggle")
			assert.False(t, otherListed, "hints must not apply to another endpoint path")
		})
	}
}

// TestSniffedGETDoesNotRecordAnnotations verifies that a 2xx GET response with
// a non-event-stream Content-Type shaped like a tools/list result is filtered
// but never records tool annotations for the session.
func TestSniffedGETDoesNotRecordAnnotations(t *testing.T) {
	t.Parallel()

	annotations := newTestSessionAnnotations()
	req := withTestIdentity(httptest.NewRequest(http.MethodGet, "/mcp", nil), "alice")
	req.Header.Set("Mcp-Session-Id", testSessionA)
	rr := httptest.NewRecorder()
	w := newSSEStreamFilterWriter(rr, &stubAuthorizer{allowed: true}, req, annotations, nil)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, err := io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+readOnlyList+`}`)
	require.NoError(t, err)
	w.finish()

	assert.Zero(t, annotations.sessions.Len(), "sniffed non-SSE GET must not record annotations")
}

// TestToolsCallIgnoresHintsFromOtherEndpointPath verifies that a POST tools/list
// on another endpoint path does not supply annotations for tools/call on /mcp.
func TestToolsCallIgnoresHintsFromOtherEndpointPath(t *testing.T) {
	t.Parallel()

	p := newProxy(t, []string{readOnlyPermit})
	p.backend.mode.Store("read-only")

	listReq := httptest.NewRequest(http.MethodPost, "/other",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)))
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("Mcp-Session-Id", testSessionA)
	listRR := httptest.NewRecorder()
	p.handler.ServeHTTP(listRR, withTestIdentity(listReq, "alice"))
	require.Contains(t, listRR.Body.String(), "toggle")

	sendInSession(t, p.handler, "alice", testSessionA, "tools/call", `{"name":"toggle","arguments":{}}`)
	assert.Zero(t, p.backend.calls.Load(), "tools/call on /mcp must not use hints learned on /other")
}

// TestSessionAnnotationsWritesOnlyToolsLists checks that only a tools list in a
// session creates a session entry.
func TestSessionAnnotationsWritesOnlyToolsLists(t *testing.T) {
	t.Parallel()

	result := func(r string) string { return `{"jsonrpc":"2.0","id":1,"result":` + r + `}` }
	tests := []struct {
		name      string
		method    string
		body      string
		modern    bool
		wantEntry bool
	}{
		{"tools/list", string(mcp.MethodToolsList), result(readOnlyList), false, true},
		{"prompts/list", string(mcp.MethodPromptsList), result(`{"prompts":[]}`), false, false},
		{"stateless tools/list", string(mcp.MethodToolsList), result(readOnlyList), true, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			annotations := newTestSessionAnnotations()
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			})
			req := withTestIdentity(sessionRequest(t, testSessionA, nil), "alice")
			if tc.modern {
				req.Header.Set("MCP-Protocol-Version", mcpparser.MCPVersionModern)
			}
			featureOp := MCPMethodToFeatureOperation[tc.method]
			parsed := &mcpparser.ParsedMCPRequest{Method: tc.method, ID: float64(1)}
			authorizeListAndServe(httptest.NewRecorder(), req, &stubAuthorizer{allowed: true},
				parsed, featureOp, annotations, nil, next)
			assert.Equal(t, tc.wantEntry, annotations.sessions.Len() == 1)
		})
	}
}
