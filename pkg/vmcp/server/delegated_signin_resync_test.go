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
)

func requireCalled(t *testing.T, response *httptest.ResponseRecorder, want string) {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), want)
}

// A later token for the same user, as after a refresh, resyncs the same way.
func TestSignInResync_RefreshedToken(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
	registered := f.rpc(t, mcpparser.MCPVersionLegacy)
	registered.open(t)
	require.Equal(t, []string{signInToolName}, listedToolNames(t, registered.post(t, "tools/list", "", nil)))

	f.connectA(t)
	refreshed := registered
	refreshed.token = f.rpc(t, mcpparser.MCPVersionLegacy).token
	require.NotEqual(t, registered.token, refreshed.token)
	requireCalled(t, refreshed.call(t, signInToolName, nil), "No sign-in is pending")
	assert.Equal(t, []string{"tool-a"}, listedToolNames(t, refreshed.post(t, "tools/list", "", nil)))
}

// A sign-in call that is still pending leaves the session's tools alone. The
// credential is seeded after the call, so the list could only change if
// something resynced later on its own. Whether a list_changed was sent cannot
// be observed without waiting on a timer, so the test does not check it.
func TestSignInResync_StillPendingDoesNotResync(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
	rpc := f.rpc(t, mcpparser.MCPVersionLegacy)
	rpc.open(t)
	require.Equal(t, []string{signInToolName}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	requireCalled(t, rpc.call(t, signInToolName, nil), "requires upstream authorization")

	f.connectA(t)
	assert.Equal(t, []string{signInToolName}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
}

// An optimizer session resyncs too: the sign-in tool is called through
// call_tool, and find_tool then searches the rebuilt index.
func TestSignInResync_Optimizer(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true, optimizer: true})
	rpc := f.rpc(t, mcpparser.MCPVersionLegacy)
	rpc.open(t)
	require.ElementsMatch(t, []string{"find_tool", "call_tool"}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	find := func(query string) []string {
		response := rpc.call(t, "find_tool", map[string]any{"tool_description": query})
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var envelope struct {
			Result struct {
				StructuredContent struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"structuredContent"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope), response.Body.String())
		names := make([]string, 0, len(envelope.Result.StructuredContent.Tools))
		for _, tool := range envelope.Result.StructuredContent.Tools {
			names = append(names, tool.Name)
		}
		return names
	}
	assert.Contains(t, find("sign in"), signInToolName)
	assert.NotContains(t, find("tool-a"), "tool-a")

	f.connectA(t)
	requireCalled(t, rpc.call(t, "call_tool", map[string]any{"tool_name": signInToolName, "parameters": map[string]any{}}),
		"No sign-in is pending")

	assert.Contains(t, find("tool-a"), "tool-a")
	assert.NotContains(t, find("sign in"), signInToolName)
}

// A sign-in call that fails leaves the session's tools alone, even though the
// user connected the provider before the call: here the view cannot be built
// because the only backend is down.
func TestSignInResync_FailedCallDoesNotResync(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
	rpc := f.rpc(t, mcpparser.MCPVersionLegacy)
	rpc.open(t)
	require.Equal(t, []string{signInToolName}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	f.connectA(t)
	f.a.down.Store(true)
	response := rpc.call(t, signInToolName, nil)
	assert.NotContains(t, response.Body.String(), "No sign-in is pending", response.Body.String())

	f.a.down.Store(false)
	assert.Equal(t, []string{signInToolName}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
}

// A sign-in call for a backend that is now connected but offers the caller
// nothing is answered as not found, and it still drops the stale sign-in tool
// from the session.
func TestSignInResync_ConnectedBackendOffersNothing(t *testing.T) {
	t.Parallel()
	f := newCredentialFixture(t, credentialFixtureOpts{signIn: true, uncached: true})
	rpc := f.rpc(t, mcpparser.MCPVersionLegacy)
	rpc.open(t)
	require.Equal(t, []string{signInToolName}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	f.connectA(t)
	f.a.hideTools()
	response := rpc.call(t, signInToolName, nil)
	assert.Contains(t, response.Body.String(), "not found", response.Body.String())
	assert.Empty(t, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
}
