// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
)

const (
	mecatlSignIn = credentialProvider + ".sign_in"
	mecatlTool   = credentialProvider + ".tool-a"
)

// mecatlRequest sends one request the way Mecatl's gateway client does: a new
// 2025-11-25 session opened with a new call-bound token, then the one
// operation under that token and session. It returns the response and the
// client, so a test can send the same token and session again.
func (f *credentialFixture) mecatlRequest(t *testing.T, details map[string]any, method, tool string) (
	*httptest.ResponseRecorder, credentialRPC,
) {
	t.Helper()
	rpc := f.boundRPC(t, details)
	rpc.version = mcpparser.MCPVersionLegacy
	require.Equal(t, http.StatusOK, rpc.open(t).Code)
	return rpc.send(t, method, tool), rpc
}

func (c credentialRPC) send(t *testing.T, method, tool string) *httptest.ResponseRecorder {
	t.Helper()
	if method == "tools/list" {
		return c.post(t, method, "", nil)
	}
	return c.call(t, tool, map[string]any{})
}

func (f *credentialFixture) mecatlList(t *testing.T) toolsList {
	t.Helper()
	response, _ := f.mecatlRequest(t,
		map[string]any{"server": credentialProvider, "method": "tools/list"},
		"tools/list", "")
	return parseToolsList(t, response)
}

func (f *credentialFixture) mecatlCall(t *testing.T, tool string) (*httptest.ResponseRecorder, credentialRPC) {
	t.Helper()
	hash, err := callbinding.ArgumentsSHA256(json.RawMessage(`{}`))
	require.NoError(t, err)
	return f.mecatlRequest(t, map[string]any{
		"server": credentialProvider, "tool": tool, "arguments_sha256": hash, "operation_id": "op-1",
	}, "tools/call", tool)
}

func requireCallBindingRefusal(t *testing.T, response *httptest.ResponseRecorder, status int, reason string) {
	t.Helper()
	require.Equal(t, status, response.Code, response.Body.String())
	var envelope struct {
		Error struct {
			Data struct {
				Reason string `json:"reason"`
			} `json:"data"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope), response.Body.String())
	assert.Equal(t, reason, envelope.Error.Data.Reason, response.Body.String())
}

// TestDelegatedSignIn_MecatlFlow replays Mecatl's use of vMCP: every listing
// and tool call opens a new 2025-11-25 session with a new call-bound token,
// and tool names carry the "{workload}." prefix.
func TestDelegatedSignIn_MecatlFlow(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true, prefixFormat: "{workload}."})

	// 1. A pending server lists only its sign-in tool.
	list := f.mecatlList(t)
	require.Equal(t, []string{mecatlSignIn}, list.names())
	assert.Equal(t, map[string]any{"server": credentialProvider, "provider": credentialProvider},
		list.Tools[0].Meta[signInMarkerKey])

	// 2. Calling it gets the provider prompt, and no credential reaches A.
	response, _ := f.mecatlCall(t, mecatlSignIn)
	requireSignInPrompt(t, response)
	assertNoCredentialReached(t, f.a)

	// 3. The user connects. The listing Mecatl holds is now stale: its name
	// is refused, which is what makes Mecatl list again.
	f.connectA(t)
	response, _ = f.mecatlCall(t, mecatlSignIn)
	requireCallBindingRefusal(t, response, http.StatusForbidden, callbinding.ReasonToolNotFound)

	// 4. A new listing shows A's real tool and no sign-in tool.
	require.Equal(t, []string{mecatlTool}, f.mecatlList(t).names())

	// 5. The real tool runs with the user's credential.
	response, _ = f.mecatlCall(t, mecatlTool)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.False(t, toolCredentialResult(t, response).IsError, response.Body.String())
	assert.Contains(t, response.Body.String(), "called tool-a")
	assertCredentialHeaders(t, credentialedHeaders(f.a), credentialToken)

	// 6. The credential lapses, and 7. the call is refused before dispatch.
	// The refusal does not spend the token: the same token on the same session
	// is refused as not found again, not as reused.
	f.removeCredential(t)
	before := len(f.a.headers())
	response, rpc := f.mecatlCall(t, mecatlTool)
	requireCallBindingRefusal(t, response, http.StatusForbidden, callbinding.ReasonToolNotFound)
	requireCallBindingRefusal(t, rpc.send(t, "tools/call", mecatlTool), http.StatusForbidden,
		callbinding.ReasonToolNotFound)
	assert.Equal(t, before, len(f.a.headers()), "the refused calls must not reach the backend")

	// 8. A new listing offers the sign-in tool again.
	require.Equal(t, []string{mecatlSignIn}, f.mecatlList(t).names())
}
