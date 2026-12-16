// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	httpauthz "github.com/stacklok/toolhive/pkg/authz/authorizers/http"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// countingPDP is an HTTP PDP that permits every request and records how often
// it was asked and the last amount argument it saw, read exactly.
type countingPDP struct {
	calls   atomic.Int32
	lastArg atomic.Value
}

func newCountingPDP(t *testing.T) (*countingPDP, authorizers.Authorizer) {
	t.Helper()
	pdp := &countingPDP{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pdp.calls.Add(1)
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		var porc struct {
			Context struct {
				MCP struct {
					Args map[string]json.Number `json:"args"`
				} `json:"mcp"`
			} `json:"context"`
		}
		if decoder.Decode(&porc) == nil {
			pdp.lastArg.Store(string(porc.Context.MCP.Args["amount"]))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"allow": true})
	}))
	t.Cleanup(server.Close)

	authorizer, err := httpauthz.NewAuthorizer(httpauthz.ConfigOptions{
		HTTP:         &httpauthz.ConnectionConfig{URL: server.URL},
		Context:      &httpauthz.ContextConfig{IncludeArgs: true},
		ClaimMapping: "standard",
	}, "test-server")
	require.NoError(t, err)
	t.Cleanup(func() { _ = authorizer.Close() })
	return pdp, authorizer
}

func newPermitAllCedar(t *testing.T) authorizers.Authorizer {
	t.Helper()
	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies:     []string{`permit(principal, action, resource);`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)
	return authorizer
}

func TestMiddlewareRejectsNumbersWithoutExactFloat64Form(t *testing.T) {
	t.Parallel()

	// rounded is 2^53+1, which a float64 reads as 2^53.
	const rounded = `9007199254740993`
	request := func(method, params string) string {
		return `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":` + params + `}`
	}

	bothAuthorizers := []string{"httpv1", "cedar"}
	tests := []struct {
		name        string
		authorizers []string // "" runs without the authorization middleware
		body        string
		rejected    bool
		wantPDPArg  string
	}{
		{
			name:     "refuses 2^53+1 in tool arguments",
			body:     request("tools/call", `{"name":"transfer","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name:     "refuses 2^53+1 in prompt arguments",
			body:     request("prompts/get", `{"name":"report","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name: "refuses 2^53+1 in call_tool parameters",
			body: request("tools/call",
				`{"name":"call_tool","arguments":{"tool_name":"transfer","parameters":{"amount":`+rounded+`}}}`),
			rejected: true,
		},
		{
			name:     "refuses 2^53+1 in events/poll arguments",
			body:     request("events/poll", `{"name":"clock-tick","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name:     "refuses 2^53+1 in events/stream arguments",
			body:     request("events/stream", `{"name":"clock-tick","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name:     "refuses 2^53+1 in events/subscribe arguments",
			body:     request("events/subscribe", `{"name":"repo.push","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name:     "refuses 2^53+1 in events/unsubscribe arguments",
			body:     request("events/unsubscribe", `{"name":"repo.push","arguments":{"amount":`+rounded+`}}`),
			rejected: true,
		},
		{
			name:       "allows 2^53",
			body:       request("tools/call", `{"name":"transfer","arguments":{"amount":9007199254740992}}`),
			wantPDPArg: "9007199254740992",
		},
		{
			name: "allows 2^53+1 as a tools/call progress token",
			body: request("tools/call",
				`{"name":"transfer","arguments":{"amount":1},"_meta":{"progressToken":`+rounded+`}}`),
			wantPDPArg: "1",
		},
		{
			// resources/read and skills/get hand the authorizer no arguments, so a
			// number anywhere in their params, even under "arguments", is never
			// read by a policy.
			name: "allows 2^53+1 in resources/read params",
			body: request("resources/read",
				`{"uri":"public://readme","arguments":{"n":`+rounded+`},"_meta":{"progressToken":`+rounded+`}}`),
		},
		{
			name: "allows 2^53+1 in skills/get params",
			body: request("skills/get",
				`{"uri":"mcp://example/allowed","arguments":{"n":`+rounded+`},"_meta":{"progressToken":`+rounded+`}}`),
		},
		{
			name: "allows 2^53+1 in a list request",
			body: request("tools/list", `{"_meta":{"progressToken":`+rounded+`}}`),
		},
		{
			name:        "no authorization passes 2^53+1 through",
			authorizers: []string{""},
			body:        request("tools/call", `{"name":"transfer","arguments":{"amount":`+rounded+`}}`),
		},
	}

	for _, tt := range tests {
		names := tt.authorizers
		if names == nil {
			names = bothAuthorizers
		}
		for _, authorizerName := range names {
			t.Run(authorizerName+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				var backendBody []byte
				backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					backendBody, _ = io.ReadAll(r.Body)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"tools":[]}}`))
				})

				passThroughTools := map[string]struct{}{"call_tool": {}}
				var pdp *countingPDP
				handler := func() http.Handler {
					switch authorizerName {
					case "httpv1":
						var authorizer authorizers.Authorizer
						pdp, authorizer = newCountingPDP(t)
						return Middleware(authorizer, backend, passThroughTools)
					case "cedar":
						return Middleware(newPermitAllCedar(t), backend, passThroughTools)
					default:
						return backend
					}
				}()

				marker := &mcpparser.AuthzDenialMarker{}
				req := rawMCPRequest(t, tt.body)
				req = req.WithContext(mcpparser.WithAuthzDenialMarker(req.Context(), marker))
				recorder := httptest.NewRecorder()
				mcpparser.ParsingMiddleware(handler).ServeHTTP(recorder, req)

				if !tt.rejected {
					require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
					assert.Equal(t, tt.body, string(backendBody), "backend receives the original bytes")
					assert.False(t, marker.Denied)
					if pdp != nil && tt.wantPDPArg != "" {
						assert.Equal(t, tt.wantPDPArg, pdp.lastArg.Load())
					}
					return
				}

				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				assert.Nil(t, backendBody, "backend must not be called")
				if pdp != nil {
					assert.Zero(t, pdp.calls.Load(), "PDP must not be consulted")
				}
				assert.True(t, marker.Denied, "audit must record the refusal as a denial")

				var response struct {
					ID    json.Number `json:"id"`
					Error struct {
						Code    int64  `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				decoder := json.NewDecoder(bytes.NewReader(recorder.Body.Bytes()))
				decoder.UseNumber()
				require.NoError(t, decoder.Decode(&response))
				assert.Equal(t, json.Number("7"), response.ID)
				assert.Equal(t, mcpparser.CodeInvalidRequest, response.Error.Code)
				assert.Equal(t, "Invalid Request", response.Error.Message)
			})
		}
	}
}
