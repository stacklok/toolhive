// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/codemode"
)

const (
	connectMessage = "Connect your " + connectProvider + " account to use the " + connectBackendID + " server."
	// The text is the embedder's, so it differs from the elicitation message.
	connectDefaultFallback = "Your " + connectProvider + " account is not connected, so the " + connectBackendID +
		" server cannot be used yet. Connect the account from a client that can open the connect page, or ask your administrator how to connect it."
	connectFallbackText = "Open the console to connect acme-crm, then retry."
	connectFallbackURL  = "https://console.example.com/connect"
	connectNoSignIn     = "No sign-in is pending for " + connectBackendID + "."
)

var connectVersions = []string{mcpparser.MCPVersionLegacy, mcpparser.MCPVersionModern}

// connectWire is a response to a tools/call, whatever its shape.
type connectWire struct {
	Result *struct {
		ResultType    string `json:"resultType"`
		IsError       bool   `json:"isError"`
		RequestState  json.RawMessage
		Content       []struct{ Type, Text string }
		InputRequests map[string]struct {
			Method string `json:"method"`
			Params struct {
				Mode    string `json:"mode"`
				Message string `json:"message"`
				URL     string `json:"url"`
			} `json:"params"`
		} `json:"inputRequests"`
	} `json:"result"`
	Error *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

func decodeConnectWire(t *testing.T, response *httptest.ResponseRecorder) connectWire {
	t.Helper()
	var wire connectWire
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &wire), response.Body.String())
	return wire
}

// requireConnectLink checks that response is the version's URL elicitation
// answer for the provider and returns the link it carries.
func requireConnectLink(t *testing.T, f *connectFixture, version string, response *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	wire := decodeConnectWire(t, response)
	var id, mode, message, link string
	if version == mcpparser.MCPVersionLegacy {
		require.Nil(t, wire.Result, response.Body.String())
		require.NotNil(t, wire.Error, response.Body.String())
		require.Equal(t, -32042, wire.Error.Code, response.Body.String())
		var data struct {
			Elicitations []struct {
				Mode          string `json:"mode"`
				ElicitationID string `json:"elicitationId"`
				URL           string `json:"url"`
				Message       string `json:"message"`
			} `json:"elicitations"`
		}
		require.NoError(t, json.Unmarshal(wire.Error.Data, &data), response.Body.String())
		require.Len(t, data.Elicitations, 1, response.Body.String())
		e := data.Elicitations[0]
		id, mode, message, link = e.ElicitationID, e.Mode, e.Message, e.URL
	} else {
		require.NotNil(t, wire.Result, response.Body.String())
		require.Equal(t, "input_required", wire.Result.ResultType, response.Body.String())
		assert.Empty(t, wire.Result.RequestState, "the answer carries no requestState")
		require.Len(t, wire.Result.InputRequests, 1, response.Body.String())
		for key, req := range wire.Result.InputRequests {
			assert.Equal(t, "elicitation/create", req.Method)
			id, mode, message, link = key, req.Params.Mode, req.Params.Message, req.Params.URL
		}
	}
	assert.True(t, strings.HasPrefix(id, "connect-"+connectProvider+"-"), id)
	assert.Equal(t, "url", mode)
	assert.Equal(t, connectMessage, message)
	assert.Equal(t, f.issuer+"/oauth/connect?provider="+connectProvider, link)
	return link
}

// requireConnectIsError checks that response is an isError tool result with
// exactly text, and that forbiddenURL is nowhere in the body.
func requireConnectIsError(t *testing.T, response *httptest.ResponseRecorder, text, forbiddenURL string) {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	wire := decodeConnectWire(t, response)
	require.NotNil(t, wire.Result, response.Body.String())
	assert.True(t, wire.Result.IsError, response.Body.String())
	require.Len(t, wire.Result.Content, 1, response.Body.String())
	assert.Equal(t, text, wire.Result.Content[0].Text)
	assert.NotContains(t, response.Body.String(), forbiddenURL)
}

// connectOpenSession opens the client's session the way its version does and returns
// the tools it lists.
func connectOpenSession(t *testing.T, rpc *credentialRPC) []string {
	t.Helper()
	require.Equal(t, http.StatusOK, rpc.open(t).Code)
	return parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names()
}

// connectSignInClient returns a client of the version, with URL mode declared or
// not, whose session lists only the sign-in tool.
func (f *connectFixture) connectSignInClient(t *testing.T, version string, declared bool) credentialRPC {
	t.Helper()
	rpc := f.rpc(t, version)
	if !declared {
		rpc.caps = nil
	}
	require.Equal(t, []string{f.signInTool()}, connectOpenSession(t, &rpc))
	return rpc
}

func (f *connectFixture) connectCallBound(t *testing.T, tool string) credentialRPC {
	t.Helper()
	hash, err := callbinding.ArgumentsSHA256(json.RawMessage(`{}`))
	require.NoError(t, err)
	return f.boundRPC(t, map[string]any{
		"server": connectBackendID, "tool": tool, "arguments_sha256": hash, "operation_id": "op-1",
	})
}

func connectFallbackAnswerer(t *testing.T) vmcp.ConnectAnswerer {
	t.Helper()
	elicitation, err := vmcp.NewURLElicitation("connect-acme-crm-embedder", connectFallbackURL,
		"Connect acme-crm")
	require.NoError(t, err)
	answer, err := vmcp.NewURLElicitationRequiredError(elicitation)
	require.NoError(t, err)
	answer, err = answer.WithFallback(connectFallbackText)
	require.NoError(t, err)
	return func(context.Context, vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
		return answer, nil
	}
}

// connectPlainAnswerer is an embedder answer with a link and no fallback text.
func connectPlainAnswerer(t *testing.T) vmcp.ConnectAnswerer {
	t.Helper()
	elicitation, err := vmcp.NewURLElicitation("connect-acme-crm-embedder", connectFallbackURL, connectMessage)
	require.NoError(t, err)
	answer, err := vmcp.NewURLElicitationRequiredError(elicitation)
	require.NoError(t, err)
	return func(context.Context, vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
		return answer, nil
	}
}

// TestConnectLinkRendering pins the answer an unconnected user's call to the
// sign-in tool gets for each version, with URL mode declared or not, and with
// the default answerer or one carrying a fallback text.
func TestConnectLinkRendering(t *testing.T) {
	t.Parallel()
	for _, version := range connectVersions {
		modern := version == mcpparser.MCPVersionModern
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			t.Run("URL mode declared", func(t *testing.T) {
				t.Parallel()
				f := newConnectFixture(t, connectFixtureOpts{})
				rpc := f.connectSignInClient(t, version, true)
				var response *httptest.ResponseRecorder
				requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, f.signInTool(), nil) })
				requireConnectLink(t, f, version, response)
			})

			t.Run("URL mode not declared, default answerer", func(t *testing.T) {
				t.Parallel()
				f := newConnectFixture(t, connectFixtureOpts{})
				rpc := f.connectSignInClient(t, version, false)
				var response *httptest.ResponseRecorder
				requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, f.signInTool(), nil) })
				requireConnectIsError(t, response, connectDefaultFallback, f.issuer+"/oauth/connect")
			})

			t.Run("URL mode not declared, embedder answer without a fallback", func(t *testing.T) {
				t.Parallel()
				f := newConnectFixture(t, connectFixtureOpts{answerer: connectPlainAnswerer(t)})
				rpc := f.connectSignInClient(t, version, false)
				var response *httptest.ResponseRecorder
				requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, f.signInTool(), nil) })
				if !modern {
					requireConnectIsError(t, response, connectMessage, connectFallbackURL)
					return
				}
				require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
				wire := decodeConnectWire(t, response)
				require.NotNil(t, wire.Error, response.Body.String())
				assert.Equal(t, -32021, wire.Error.Code)
				assert.Contains(t, wire.Error.Message, connectMessage)
				assert.NotContains(t, response.Body.String(), connectFallbackURL)
				var data struct {
					Required map[string]map[string]any `json:"requiredCapabilities"`
				}
				require.NoError(t, json.Unmarshal(wire.Error.Data, &data), response.Body.String())
				assert.Contains(t, data.Required["elicitation"], "url")
			})

			t.Run("URL mode not declared, with a fallback text", func(t *testing.T) {
				t.Parallel()
				f := newConnectFixture(t, connectFixtureOpts{answerer: connectFallbackAnswerer(t)})
				rpc := f.connectSignInClient(t, version, false)
				var response *httptest.ResponseRecorder
				requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, f.signInTool(), nil) })
				requireConnectIsError(t, response, connectFallbackText, connectFallbackURL)
			})
		})
	}
}

// TestConnectLinkRealTool answers a lapsed credential on a tool the user was
// listed, not only the sign-in tool.
func TestConnectLinkRealTool(t *testing.T) {
	t.Parallel()
	for _, version := range connectVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			f := newConnectFixture(t, connectFixtureOpts{})
			f.seedRow(t, &storage.UpstreamTokens{
				AccessToken: connectAccessToken, ExpiresAt: time.Now().Add(time.Hour),
			})
			rpc := f.rpc(t, version)
			require.Equal(t, []string{connectBackendTool}, connectOpenSession(t, &rpc))

			// The access token expires and there is no refresh token to renew it.
			f.seedRow(t, &storage.UpstreamTokens{
				AccessToken: connectAccessToken, ExpiresAt: time.Now().Add(-time.Hour),
			})
			var response *httptest.ResponseRecorder
			requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, connectBackendTool, nil) })
			requireConnectLink(t, f, version, response)
		})
	}
}

// TestConnectLinkFullLoop follows the user from the answer through the link
// to a working call.
func TestConnectLinkFullLoop(t *testing.T) {
	t.Parallel()
	for _, version := range connectVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			f := newConnectFixture(t, connectFixtureOpts{uncached: true})
			rpc := f.connectSignInClient(t, version, true)
			link := requireConnectLink(t, f, version, rpc.call(t, f.signInTool(), nil))
			assertNoCredentialReached(t, f.backend)

			assert.Equal(t, "connected", f.followConnectLink(t, link, connectUserSubject))

			// The sign-in tool is no longer pending, so the retry says so and the
			// next list shows the backend's own tool.
			response := rpc.call(t, f.signInTool(), nil)
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			result := toolCredentialResult(t, response)
			assert.False(t, result.IsError, response.Body.String())
			assert.Contains(t, response.Body.String(), connectNoSignIn)
			require.Equal(t, []string{connectBackendTool}, parseToolsList(t, rpc.post(t, "tools/list", "", nil)).names())

			rpc.requireSuccess(t, connectBackendTool, nil)
			headers := f.backend.headers()
			assertCredentialHeaders(t, headers[len(headers)-1:], connectAccessToken)
		})
	}
}

// TestConnectLinkCallBound shows a call-bound token gets the answer for its
// one call, is spent by it, and that a new token for the real tool works once
// the user has connected.
func TestConnectLinkCallBound(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t, connectFixtureOpts{uncached: true})

	first := f.connectCallBound(t, f.signInTool())
	var response *httptest.ResponseRecorder
	requireBackendUntouched(t, f.backend, func() { response = first.call(t, f.signInTool(), map[string]any{}) })
	link := requireConnectLink(t, f, mcpparser.MCPVersionModern, response)

	reused := first.call(t, f.signInTool(), map[string]any{})
	require.Equal(t, http.StatusUnauthorized, reused.Code, reused.Body.String())
	assert.Contains(t, reused.Body.String(), `"reason":"token_reused"`)

	require.Equal(t, "connected", f.followConnectLink(t, link, connectUserSubject))

	fresh := f.connectCallBound(t, connectBackendTool)
	freshResponse := fresh.call(t, connectBackendTool, map[string]any{})
	require.Equal(t, http.StatusOK, freshResponse.Code, freshResponse.Body.String())
	assert.False(t, toolCredentialResult(t, freshResponse).IsError, freshResponse.Body.String())
	assert.Contains(t, freshResponse.Body.String(), "called "+connectBackendTool)
	headers := f.backend.headers()
	assertCredentialHeaders(t, headers[len(headers)-1:], connectAccessToken)
}

// TestConnectLinkOtherUser opens the link as someone other than the user whose
// call was answered. The credential goes to the user who signed in at the
// identity provider, and the caller stays unconnected.
func TestConnectLinkOtherUser(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t, connectFixtureOpts{})
	alice := f.connectSignInClient(t, mcpparser.MCPVersionModern, true)
	link := requireConnectLink(t, f, mcpparser.MCPVersionModern, alice.call(t, f.signInTool(), nil))

	assert.Equal(t, "connected", f.followConnectLink(t, link, connectOtherSubject))

	bob, err := f.userRow(t, credentialOther)
	require.NoError(t, err)
	assert.Equal(t, connectAccessToken, bob.AccessToken)
	_, err = f.userRow(t, credentialUser)
	require.ErrorIs(t, err, storage.ErrNotFound)
	requireConnectLink(t, f, mcpparser.MCPVersionModern, alice.call(t, f.signInTool(), nil))
}

func TestConnectLinkUnknownSubject(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t, connectFixtureOpts{})
	alice := f.connectSignInClient(t, mcpparser.MCPVersionModern, true)
	link := requireConnectLink(t, f, mcpparser.MCPVersionModern, alice.call(t, f.signInTool(), nil))

	assert.Equal(t, "not_connected", f.followConnectLink(t, link, connectUnknownSubject))

	for _, user := range []string{credentialUser, credentialOther} {
		_, err := f.userRow(t, user)
		require.ErrorIs(t, err, storage.ErrNotFound, user)
	}
}

// TestConnectLinkProviderFailure leaves the user's stored credential as it was
// when the provider refuses or fails.
func TestConnectLinkProviderFailure(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*fakeOAuthProvider){
		"user cancels":   func(p *fakeOAuthProvider) { p.cancel.Store(true) },
		"token endpoint": func(p *fakeOAuthProvider) { p.failToken.Store(http.StatusInternalServerError) },
	}
	for name, fail := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newConnectFixture(t, connectFixtureOpts{})
			existing := &storage.UpstreamTokens{
				AccessToken: "existing-access", RefreshToken: "existing-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}
			f.seedRow(t, existing)
			before, err := f.userRow(t, credentialUser)
			require.NoError(t, err)

			fail(f.provider)
			link, err := f.as.ConnectURL(connectProvider)
			require.NoError(t, err)
			assert.Equal(t, "not_connected", f.followConnectLink(t, link, connectUserSubject))

			after, err := f.userRow(t, credentialUser)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

// TestConnectLinkStorageOutage shows an unreadable credential store is
// answered as unavailable and never as a link to connect.
func TestConnectLinkStorageOutage(t *testing.T) {
	t.Parallel()
	for _, version := range connectVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			var down atomic.Bool
			f := newConnectFixture(t, connectFixtureOpts{fault: storage.ErrNoCanonicalUser, faultOn: &down})
			f.seedRow(t, &storage.UpstreamTokens{
				AccessToken: connectAccessToken, ExpiresAt: time.Now().Add(time.Hour),
			})
			rpc := f.rpc(t, version)
			require.Equal(t, []string{connectBackendTool}, connectOpenSession(t, &rpc))

			down.Store(true)
			var response *httptest.ResponseRecorder
			requireBackendUntouched(t, f.backend, func() { response = rpc.call(t, connectBackendTool, nil) })
			assertCredentialUnavailable(t, response)
			assert.NotContains(t, response.Body.String(), "/oauth/connect")
		})
	}
}

// TestConnectLinkCodeMode shows a script's tool call that needs a connect fails
// the script with the answer's text and without its URL.
func TestConnectLinkCodeMode(t *testing.T) {
	t.Parallel()
	f := newConnectFixture(t, connectFixtureOpts{codeMode: &codemode.Config{}})
	f.seedRow(t, &storage.UpstreamTokens{
		AccessToken: connectAccessToken, ExpiresAt: time.Now().Add(time.Hour),
	})
	rpc := f.rpc(t, mcpparser.MCPVersionModern)
	require.Contains(t, connectOpenSession(t, &rpc), "execute_tool_script")
	f.seedRow(t, &storage.UpstreamTokens{
		AccessToken: connectAccessToken, ExpiresAt: time.Now().Add(-time.Hour),
	})

	var response *httptest.ResponseRecorder
	requireBackendUntouched(t, f.backend, func() {
		response = rpc.call(t, "execute_tool_script", map[string]any{"script": "return " + connectBackendTool + "()"})
	})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), "URL elicitation required: "+connectMessage)
	assert.NotContains(t, response.Body.String(), "/oauth/connect")
}
