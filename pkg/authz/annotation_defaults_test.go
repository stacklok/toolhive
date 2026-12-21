// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	httpauthz "github.com/stacklok/toolhive/pkg/authz/authorizers/http"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

const (
	broadPermit = `permit(principal, action == Action::"call_tool", resource);`
	// Documented example: block destructive tools, guarded by `has`.
	guardedDestructiveForbid = `forbid(principal, action == Action::"call_tool", resource) ` +
		`when { resource has destructiveHint && resource.destructiveHint == true };`

	// A permit that admits only tools that declare themselves read-only.
	readOnlyPermit = `permit(principal, action == Action::"call_tool", resource) ` +
		`when { resource has readOnlyHint && resource.readOnlyHint };`

	listPage1 = `{"tools":[` +
		`{"name":"delete_item","inputSchema":{"type":"object"},"annotations":{"destructiveHint":true}},` +
		`{"name":"read_item","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"destructiveHint":false}},` +
		`{"name":"plain_item","inputSchema":{"type":"object"}},` +
		`{"name":"mutating_item","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}},` +
		`{"name":"additive_item","inputSchema":{"type":"object"},"annotations":{"destructiveHint":false}}],` +
		`"nextCursor":"p2"}`
	// other declares only readOnlyHint true, so its destructiveHint defaults to false.
	listPage2 = `{"tools":[{"name":"other","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}`
	listEmpty = `{"tools":[]}`
	// ghost declares destructiveHint false, so the guarded forbid allows it only
	// once a list carrying it is recorded; unlisted, it gets destructiveHint true.
	listGhost = `{"tools":[{"name":"ghost","inputSchema":{"type":"object"},"annotations":{"destructiveHint":false}}]}`
	listDupe  = `{"tools":[{"name":"ghost","inputSchema":{"type":"object"},` +
		`"annotations":{"destructiveHint":false,"readOnlyHint":false,"readOnlyHint":true}}]}`
)

// pagedBackend is a minimal MCP server: paginated tools/list and a tools/call
// that counts how many calls reached it. mode selects an alternate list response.
type pagedBackend struct {
	calls atomic.Int32
	mode  atomic.Value // string
}

func (b *pagedBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Cursor string `json:"cursor"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")

	result := func(res string) {
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, res)
	}
	switch req.Method {
	case "tools/list":
		mode, _ := b.mode.Load().(string)
		switch mode {
		case "rpc-error":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"boom"}}`, req.ID)
		case "duplicate-hint":
			result(listDupe)
		case "ghost":
			result(listGhost)
		case "read-only":
			result(readOnlyList)
		default:
			switch req.Params.Cursor {
			case "":
				result(listPage1)
			case "p2":
				result(listPage2)
			default: // unknown cursor: some servers answer with an empty page
				result(listEmpty)
			}
		}
	case "tools/call":
		b.calls.Add(1)
		result(`{"content":[{"type":"text","text":"ok"}]}`)
	default:
		result(`{}`)
	}
}

// proxy is one proxy instance: its own annotation cache in front of a backend.
type proxy struct {
	handler http.Handler
	backend *pagedBackend
}

// proxyOption wraps the proxy handler with extra middleware, outermost last.
type proxyOption func(t *testing.T, h http.Handler) http.Handler

// withToolOverrides puts the tool filter middlewares in front of the parser in
// runner order (list mapping, then call mapping, outermost first). Authz sees
// backend names; the list is renamed on the way out.
func withToolOverrides(overrides map[string]string) proxyOption {
	return func(t *testing.T, h http.Handler) http.Handler {
		t.Helper()
		var opts []mcpparser.ToolMiddlewareOption
		for actual, override := range overrides {
			opts = append(opts, mcpparser.WithToolsOverride(actual, override, ""))
		}
		for _, factory := range []func(...mcpparser.ToolMiddlewareOption) (types.MiddlewareFunction, error){
			mcpparser.NewToolCallMappingMiddleware,
			mcpparser.NewListToolsMappingMiddleware,
		} {
			mw, err := factory(opts...)
			require.NoError(t, err)
			h = mw(h)
		}
		return h
	}
}

func newProxy(t *testing.T, policies []string, opts ...proxyOption) *proxy {
	t.Helper()
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{Policies: policies, EntitiesJSON: `[]`}, "")
	require.NoError(t, err)
	backend := &pagedBackend{}
	h := mcpparser.ParsingMiddleware(Middleware(authorizer, backend, nil))
	for _, opt := range opts {
		h = opt(t, h)
	}
	return &proxy{handler: h, backend: backend}
}

func (p *proxy) send(t *testing.T, user, method, params string) *httptest.ResponseRecorder {
	t.Helper()
	return sendThrough(t, p.handler, user, method, params)
}

// sendThrough sends one request from user in that user's own MCP session.
func sendThrough(t *testing.T, h http.Handler, user, method, params string) *httptest.ResponseRecorder {
	t.Helper()
	return sendInSession(t, h, user, "session-"+user, method, params)
}

// sendInSession sends one request from user, carrying sessionID in the
// Mcp-Session-Id header. An empty sessionID sends no header.
func sendInSession(t *testing.T, h http.Handler, user, sessionID, method, params string) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`, method, params)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, withTestIdentity(req, user))
	return rr
}

// call reports whether a tools/call for name reached the backend.
func (p *proxy) call(t *testing.T, user, name string) bool {
	t.Helper()
	before := p.backend.calls.Load()
	p.send(t, user, "tools/call", fmt.Sprintf(`{"name":%q,"arguments":{}}`, name))
	return p.backend.calls.Load() > before
}

func TestToolsCallAppliesDefaultsToUnlistedTools(t *testing.T) {
	t.Parallel()

	const (
		victim   = "victim"
		attacker = "attacker"
	)
	forbidPolicies := []string{broadPermit, guardedDestructiveForbid}

	tests := []struct {
		name string
		// run drives the proxy and returns whether the final delete_item call reached the backend.
		run func(t *testing.T, p *proxy) bool
	}{
		{"cold start, no tools/list yet", func(t *testing.T, p *proxy) bool {
			t.Helper()
			return p.call(t, attacker, "delete_item")
		}},
		{"right after page 1", func(t *testing.T, p *proxy) bool {
			t.Helper()
			p.send(t, victim, "tools/list", `{}`)
			return p.call(t, attacker, "delete_item")
		}},
		{"after page 2 listed by the caller", func(t *testing.T, p *proxy) bool {
			t.Helper()
			p.send(t, victim, "tools/list", `{}`)
			p.send(t, attacker, "tools/list", `{"cursor":"p2"}`)
			return p.call(t, attacker, "delete_item")
		}},
		{"after page 2, called by another user", func(t *testing.T, p *proxy) bool {
			t.Helper()
			p.send(t, victim, "tools/list", `{}`)
			p.send(t, attacker, "tools/list", `{"cursor":"p2"}`)
			return p.call(t, victim, "delete_item")
		}},
		{"after a garbage cursor answered with an empty page", func(t *testing.T, p *proxy) bool {
			t.Helper()
			p.send(t, victim, "tools/list", `{}`)
			p.send(t, attacker, "tools/list", `{"cursor":"garbage"}`)
			return p.call(t, attacker, "delete_item")
		}},
		{"replica B when the list only went to replica A", func(t *testing.T, replicaB *proxy) bool {
			t.Helper()
			replicaA := newProxy(t, forbidPolicies)
			replicaA.send(t, victim, "tools/list", `{}`)
			return replicaB.call(t, attacker, "delete_item")
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, tc.run(t, newProxy(t, forbidPolicies)),
				"a destructive tool must be denied by the guarded forbid")
		})
	}
}

func TestToolsCallFillsMissingHintsWithDefaults(t *testing.T) {
	t.Parallel()

	guarded := []string{broadPermit, guardedDestructiveForbid}

	tests := []struct {
		name          string
		policies      []string
		listFirst     bool
		tool          string
		expectReached bool
	}{
		{"listed tool without hints is denied by the guarded forbid", guarded, true, "plain_item", false},
		{"tool without hints is denied before the first list", guarded, false, "plain_item", false},
		{"listed tool with only readOnlyHint false gets destructiveHint true", guarded, true, "mutating_item", false},
		{"listed tool with destructiveHint false is allowed", guarded, true, "additive_item", true},
		{"listed tool with destructiveHint false is denied before the first list", guarded, false, "additive_item", false},
		{"read-only tool declaring destructiveHint false is allowed once listed", guarded, true, "read_item", true},
		{"read-only tool is denied before the first list", guarded, false, "read_item", false},
		// A read-only tool that omits destructiveHint gets destructiveHint false.
		{"read-only tool without destructiveHint is allowed once listed", guarded, true, "other", true},
		{"read-only tool without destructiveHint is denied before the first list", guarded, false, "other", false},
		{"read-only permit denies a listed tool without hints", []string{readOnlyPermit}, true, "plain_item", false},
		{"read-only permit denies a tool without hints before the first list", []string{readOnlyPermit}, false, "plain_item", false},
		{"read-only permit allows a listed read-only tool", []string{readOnlyPermit}, true, "read_item", true},
		{"policies that never read annotations allow an unlisted tool", []string{broadPermit}, false, "never_listed", true},
		{"policies that never read annotations allow a listed tool without hints", []string{broadPermit}, true, "plain_item", true},
		{"tool name matching is exact", guarded, true, "Read_Item", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, tc.policies)
			if tc.listFirst {
				// Both pages, so tools on either are listed.
				p.send(t, "u", "tools/list", `{}`)
				p.send(t, "u", "tools/list", `{"cursor":"p2"}`)
			}
			assert.Equal(t, tc.expectReached, p.call(t, "u", tc.tool))
		})
	}
}

// TestToolsCallSendsDefaultsToHTTPPDP drives the middleware with the HTTP PDP
// authorizer and checks context.mcp.annotations on the tools/call decision.
func TestToolsCallSendsDefaultsToHTTPPDP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		listFirst bool
		tool      string
		want      map[string]interface{}
	}{
		{
			name:      "listed tool without hints",
			listFirst: true,
			tool:      "plain_item",
			want: map[string]interface{}{
				"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true,
			},
		},
		{
			name: "never-listed tool",
			tool: "plain_item",
			want: map[string]interface{}{
				"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true,
			},
		},
		{
			name:      "listed tool that declares destructiveHint false",
			listFirst: true,
			tool:      "additive_item",
			want: map[string]interface{}{
				"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu       sync.Mutex
				lastPORC httpauthz.PORC
			)
			pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var porc httpauthz.PORC
				if err := json.NewDecoder(r.Body).Decode(&porc); err != nil {
					t.Errorf("decode PORC: %v", err)
				}
				mu.Lock()
				lastPORC = porc
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(httpauthz.DecisionResponse{Allow: true})
			}))
			t.Cleanup(pdp.Close)

			authorizer, err := httpauthz.NewAuthorizer(httpauthz.ConfigOptions{
				HTTP:         &httpauthz.ConnectionConfig{URL: pdp.URL},
				ClaimMapping: "mpe",
			}, "test")
			require.NoError(t, err)
			t.Cleanup(func() { _ = authorizer.Close() })

			backend := &pagedBackend{}
			h := mcpparser.ParsingMiddleware(Middleware(authorizer, backend, nil))
			if tc.listFirst {
				sendThrough(t, h, "u", "tools/list", `{}`)
			}
			sendThrough(t, h, "u", "tools/call", fmt.Sprintf(`{"name":%q,"arguments":{}}`, tc.tool))
			require.Equal(t, int32(1), backend.calls.Load(), "the call should reach the backend")

			mu.Lock()
			defer mu.Unlock()
			porcCtx, _ := lastPORC["context"].(map[string]interface{})
			mcpCtx, _ := porcCtx["mcp"].(map[string]interface{})
			assert.Equal(t, "mcp:tool:call", lastPORC["operation"])
			assert.Equal(t, tc.want, mcpCtx["annotations"])
		})
	}
}

func TestToolsListResponsesThatAreRejectedLeaveTheCacheUnchanged(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"rpc-error", "duplicate-hint"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, []string{broadPermit, guardedDestructiveForbid})
			p.send(t, "u", "tools/list", `{}`)
			p.backend.mode.Store(mode)
			p.send(t, "u", "tools/list", `{}`)

			// ghost declares destructiveHint false: if the rejected list had been
			// recorded, the guarded forbid would skip it and the call would reach
			// the backend.
			assert.False(t, p.call(t, "u", "ghost"), "a rejected list must not record its tools")
			assert.True(t, p.call(t, "u", "read_item"), "earlier entries must survive")
		})
	}

	t.Run("accepted list records the tool's hints", func(t *testing.T) {
		t.Parallel()
		p := newProxy(t, []string{broadPermit, guardedDestructiveForbid})
		p.backend.mode.Store("ghost")
		p.send(t, "u", "tools/list", `{}`)
		assert.True(t, p.call(t, "u", "ghost"))
	})
}

func TestToolsCallOverrideNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		listFirst     bool
		tool          string
		expectReached bool
	}{
		{"override name of a destructive tool is denied cold", false, "remove_item", false},
		{"override name of a destructive tool is denied after listing", true, "remove_item", false},
		{"override name of a read-only tool is allowed after listing", true, "fetch_item", true},
		{"raw backend name of a destructive tool is denied after listing", true, "delete_item", false},
		{"raw backend name of a read-only tool behaves like its override name", true, "read_item", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newProxy(t, []string{broadPermit, guardedDestructiveForbid},
				withToolOverrides(map[string]string{"delete_item": "remove_item", "read_item": "fetch_item"}))
			if tc.listFirst {
				rr := p.send(t, "u", "tools/list", `{}`)
				assert.Contains(t, rr.Body.String(), "fetch_item", "the client sees override names")
			}
			assert.Equal(t, tc.expectReached, p.call(t, "u", tc.tool))
		})
	}
}

func TestPromptsAndResourcesGetNoToolAnnotations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		params string
	}{
		{"prompts/get named like a listed tool", "prompts/get", `{"name":"delete_item"}`},
		{"prompts/get named like an unlisted tool", "prompts/get", `{"name":"unlisted"}`},
		{"resources/read", "resources/read", `{"uri":"file:///data.json"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stub := &stubAuthorizer{allowed: true}
			var seen context.Context
			backend := &pagedBackend{}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = r.Context()
				backend.ServeHTTP(w, r)
			})
			h := mcpparser.ParsingMiddleware(Middleware(stub, next, nil))

			sendThrough(t, h, "u", "tools/list", `{}`)
			seen = nil
			sendThrough(t, h, "u", tc.method, tc.params)

			require.NotNil(t, seen, "request should reach the backend")
			assert.Nil(t, authorizers.ToolAnnotationsFromContext(stub.lastCtx))
			assert.Nil(t, authorizers.ToolAnnotationsFromContext(seen))
		})
	}
}
