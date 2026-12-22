// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/proxy/streamable"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TestQuerySessionFloodKeepsListedHints checks that requests naming made-up
// sessions in the query, with no Mcp-Session-Id header, cannot push a real
// session's tool hints out of the authz middleware. The middleware scopes hints
// by the query carrier too, so the proxy must validate it like the header and
// refuse an unknown one; answering such a request as sessionless would record a
// hint entry per made-up id. The policy admits only read-only tools, and the
// real session listed "toggle" as read-only, so its call must still be admitted.
func TestQuerySessionFloodKeepsListedHints(t *testing.T) {
	t.Parallel()

	authenticate := types.NamedMiddleware{Name: "authenticate", Function: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "user", Claims: map[string]any{"iss": "issuer", "sub": "user"},
			}}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), caller)))
		})
	}}
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies: []string{`permit(principal, action == Action::"call_tool", resource) ` +
			`when { resource has readOnlyHint && resource.readOnlyHint };`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)
	authzMW := types.NamedMiddleware{Name: "authz", Function: func(next http.Handler) http.Handler {
		return mcp.ParsingMiddleware(authz.Middleware(authorizer, next, nil))
	}}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	proxy := streamable.NewHTTPProxy("127.0.0.1", port, nil, []types.NamedMiddleware{authenticate, authzMW})
	require.NoError(t, proxy.Start(ctx))
	t.Cleanup(func() { _ = proxy.Stop(context.Background()) })

	// Play the stdio backend.
	answers := map[string]json.RawMessage{
		"initialize": json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},` +
			`"serverInfo":{"name":"backend","version":"1"}}`),
		"tools/list": json.RawMessage(`{"tools":[{"name":"toggle","inputSchema":{"type":"object"},` +
			`"annotations":{"readOnlyHint":true}}]}`),
		"tools/call": json.RawMessage(`{"content":[{"type":"text","text":"done"}]}`),
	}
	go func() {
		for {
			select {
			case msg := <-proxy.GetMessageChannel():
				if req, ok := msg.(*jsonrpc2.Request); ok && req.ID.IsValid() {
					_ = proxy.ForwardResponseToClients(ctx, &jsonrpc2.Response{ID: req.ID, Result: answers[req.Method]})
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	endpoint := fmt.Sprintf("http://127.0.0.1:%d%s", port, streamable.StreamableHTTPEndpoint)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8}}
	t.Cleanup(client.CloseIdleConnections)
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)

	post := func(url, sessionID, body string) *http.Response {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`

	initResp := post(endpoint, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":`+
		`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	require.Equal(t, http.StatusOK, initResp.StatusCode)
	sessionID := initResp.Header.Get("Mcp-Session-Id")
	require.NotEmpty(t, sessionID)
	require.Equal(t, http.StatusOK, post(endpoint, sessionID, list).StatusCode)

	// One more made-up session than the middleware keeps hints for. The status
	// is checked once at the end, so a regression fails on the call below.
	refused := 0
	for i := range 4097 {
		if post(fmt.Sprintf("%s?session_id=bogus-%d", endpoint, i), "", list).StatusCode == http.StatusNotFound {
			refused++
		}
	}

	call := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"toggle","arguments":{}}}`
	assert.Equal(t, http.StatusOK, post(endpoint, sessionID, call).StatusCode,
		"the real session's call must still be authorized with the hints it listed")
	assert.Equal(t, 4097, refused, "a made-up query session must be refused as unknown")
}
