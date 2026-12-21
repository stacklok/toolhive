// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
)

const signInMarkerKey = "com.stacklok.toolhive/sign_in"

// boundRPC returns a Modern client whose token is bound to the one request
// that details describe.
func (f *credentialFixture) boundRPC(t *testing.T, details map[string]any) credentialRPC {
	t.Helper()
	details["type"] = toolcalldetails.Type
	claims := delegatedClaims()
	claims["jti"] = fmt.Sprintf("bound-%d", credentialRequestID.Add(1))
	claims["authorization_details"] = []any{details}
	return credentialRPC{handler: f.handler, version: mcpparser.MCPVersionModern,
		token: signCredentialToken(t, f.as, credentialIssuer, claims)}
}

func (f *credentialFixture) boundCall(t *testing.T, tool string) *httptest.ResponseRecorder {
	t.Helper()
	hash, err := callbinding.ArgumentsSHA256(json.RawMessage(`{}`))
	require.NoError(t, err)
	rpc := f.boundRPC(t, map[string]any{
		"server": credentialProvider, "tool": tool, "arguments_sha256": hash, "operation_id": "op-1",
	})
	return rpc.call(t, tool, map[string]any{})
}

type listedTool struct {
	Name        string         `json:"name"`
	Meta        map[string]any `json:"_meta"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

type toolsList struct {
	Tools      []listedTool `json:"tools"`
	TTLMs      *int         `json:"ttlMs"`
	CacheScope string       `json:"cacheScope"`
}

func parseToolsList(t *testing.T, response *httptest.ResponseRecorder) toolsList {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var envelope struct {
		Result *toolsList      `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope), response.Body.String())
	require.Empty(t, envelope.Error, response.Body.String())
	require.NotNil(t, envelope.Result, response.Body.String())
	return *envelope.Result
}

func (l toolsList) names() []string {
	names := make([]string, 0, len(l.Tools))
	for _, tool := range l.Tools {
		names = append(names, tool.Name)
	}
	return names
}

// requireSignInTool checks that the list is exactly the sign-in tool of
// provider A, with its marker and no-parameter schema and no annotations.
func requireSignInTool(t *testing.T, list toolsList) {
	t.Helper()
	require.Equal(t, []string{signInToolName}, list.names())
	requireSignInEntry(t, list)
}

// requireSignInEntry checks the sign-in tool's marker, schema and annotations
// in a list that may hold other tools too.
func requireSignInEntry(t *testing.T, list toolsList) {
	t.Helper()
	i := slices.Index(list.names(), signInToolName)
	require.GreaterOrEqual(t, i, 0, "the list must hold the sign-in tool: %v", list.names())
	tool := list.Tools[i]
	assert.Equal(t, map[string]any{"server": credentialProvider, "provider": credentialProvider},
		tool.Meta[signInMarkerKey])
	assert.Equal(t, map[string]any{"type": "object", "additionalProperties": false}, tool.InputSchema)
	assert.NotEqual(t, true, tool.Annotations["readOnlyHint"], "the sign-in tool must not claim to be read-only")
}

func requireSignInPrompt(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	result := toolCredentialResult(t, response)
	assert.True(t, result.IsError, response.Body.String())
	assert.Equal(t, []mcp.Content{&mcp.TextContent{
		Text: fmt.Sprintf("provider %q requires upstream authorization", credentialProvider),
	}}, result.Content)
}

// TestDelegatedSignInConnectAndLapse follows one user from not having connected
// provider A to connecting it, and from a connected provider A to a credential
// that lapses. A list_changed on the GET stream is what a 2025-11-25 client
// gets from the resync after it calls the sign-in tool; a 2026-07-28 request is
// answered from a fresh view. A 2025-11-25 session keeps its stale tool after a
// lapse until the client reconnects.
func TestDelegatedSignInConnectAndLapse(t *testing.T) {
	t.Parallel()
	for _, version := range []string{mcpparser.MCPVersionLegacy, mcpparser.MCPVersionModern} {
		legacy := version == mcpparser.MCPVersionLegacy
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			t.Run("connect", func(t *testing.T) {
				t.Parallel()
				f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
				rpc := f.rpc(t, version)
				require.Equal(t, http.StatusOK, rpc.open(t).Code)
				requireSignInTool(t, parseToolsList(t, rpc.post(t, "tools/list", "", nil)))
				var stream *listChangedStream
				if legacy {
					stream = listenForListChanged(t, f, rpc)
				}

				if legacy {
					stream.drain()
				}
				f.connectA(t)
				response := rpc.call(t, signInToolName, nil)
				require.Equal(t, http.StatusOK, response.Code, response.Body.String())
				assert.False(t, toolCredentialResult(t, response).IsError, response.Body.String())
				assert.Contains(t, response.Body.String(), "No sign-in is pending for "+credentialProvider)

				assert.Equal(t, []string{"tool-a"}, parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names())
				if legacy {
					stream.next(t)
				}
				rpc.requireSuccess(t, "tool-a", nil)
				assertCredentialHeaders(t, f.a.headers()[len(f.a.headers())-1:], credentialToken)
			})

			t.Run("lapse", func(t *testing.T) {
				t.Parallel()
				f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true, connectedA: true})
				rpc := f.rpc(t, version)
				require.Equal(t, http.StatusOK, rpc.open(t).Code)
				require.Equal(t, []string{"tool-a"}, parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names())

				f.removeCredential(t)
				response := rpc.call(t, "tool-a", nil)
				if legacy {
					// The session's own store still holds tool-a: a call that finds
					// it gone does not resync, so recovery needs a reconnect.
					require.Equal(t, http.StatusOK, response.Code, response.Body.String())
					assert.True(t, toolCredentialResult(t, response).IsError, response.Body.String())
					assert.Contains(t, response.Body.String(), "not found")
					assert.Equal(t, []string{"tool-a"}, parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names())
					return
				}
				assertCredentialRPCError(t, response, -32602, unknownToolMessage(version, "tool-a"))
				requireSignInTool(t, parseToolsList(t, rpc.post(t, "tools/list", "", nil)))
			})
		})
	}
}

func TestDelegatedSignInTool_Modern(t *testing.T) {
	t.Parallel()

	t.Run("lapse with a call-bound token", func(t *testing.T) {
		t.Parallel()
		f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true, connectedA: true})
		require.Equal(t, []string{"tool-a"},
			parseToolsList(t, f.rpc(t, mcpparser.MCPVersionModern).post(t, "tools/list", "", nil)).names())

		f.removeCredential(t)
		before := len(f.a.headers())
		response := f.boundCall(t, "tool-a")
		require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
		assert.Contains(t, response.Body.String(), `"reason":"tool_not_found"`)
		assert.Equal(t, before, len(f.a.headers()), "the refused call must not reach the backend")
	})

	t.Run("call-bound list and sign-in call", func(t *testing.T) {
		t.Parallel()
		f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
		listToken := f.boundRPC(t, map[string]any{"server": credentialProvider, "method": "tools/list"})
		requireSignInTool(t, parseToolsList(t, listToken.post(t, "tools/list", "", nil)))

		requireSignInPrompt(t, f.boundCall(t, signInToolName))
		assertNoCredentialReached(t, f.a)
	})
}

// With the capability cache on, a view with a pending backend is not cached,
// so the first list after the user connects shows the backend's real tools.
func TestDelegatedSignInTool_ConnectWithCapabilityCache(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true})
	rpc := f.rpc(t, mcpparser.MCPVersionModern)
	requireSignInTool(t, parseToolsList(t, rpc.post(t, "tools/list", "", nil)))

	f.connectA(t)
	assert.Equal(t, []string{"tool-a"}, parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names())
	rpc.requireSuccess(t, "tool-a", nil)
}
