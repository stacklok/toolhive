// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	aggmocks "github.com/stacklok/toolhive/pkg/vmcp/aggregator/mocks"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
	"github.com/stacklok/toolhive/pkg/vmcp/router"
	"github.com/stacklok/toolhive/pkg/vmcp/server"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
)

// signInView is a view in which github waits for its user to connect the "gh"
// provider and slack is connected, with sign-in tools enabled or not.
func signInView(signInTools bool) *aggregator.AggregatedCapabilities {
	target := func(id string) *vmcp.BackendTarget {
		return &vmcp.BackendTarget{WorkloadID: id, BaseURL: "http://" + id + ":8080"}
	}
	agg := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "slack_post", BackendID: "slack", InputSchema: map[string]any{"type": "object"}}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"slack_post": target("slack"),
		}},
		Pending: map[string]*authtypes.DelegatedAuthRequiredError{
			"github": authtypes.NewDelegatedAuthRequiredError("gh", nil),
		},
	}
	if signInTools {
		agg.Tools = append(agg.Tools, vmcp.Tool{
			Name: "github_sign_in", BackendID: "github", InputSchema: map[string]any{"type": "object"},
			SignIn: &vmcp.SignInMarker{Server: "github", Provider: "gh"},
		})
		agg.RoutingTable.Tools["github_sign_in"] = target("github")
		agg.SignInNames = map[string]string{"github": "github_sign_in", "slack": "slack_sign_in"}
	}
	return agg
}

// newSignInServer builds a vMCP over signInView through server.New, whose
// backend client fails the test if any call reaches a backend, and whose
// authentication maps a bearer token to the claims of a token bound to a call
// of the tool named by the token on the server before the first "/".
func newSignInServer(t *testing.T, signInTools bool) string {
	t.Helper()
	return newSignInServerOver(t, signInView(signInTools))
}

// newSignInServerOver is newSignInServer over any view.
func newSignInServerOver(t *testing.T, capabilities *aggregator.AggregatedCapabilities) string {
	t.Helper()
	ctrl := gomock.NewController(t)
	backends := []vmcp.Backend{
		{ID: "github", Name: "github", BaseURL: "http://github:8080", HealthStatus: vmcp.BackendHealthy},
		{ID: "slack", Name: "slack", BaseURL: "http://slack:8080", HealthStatus: vmcp.BackendHealthy},
	}
	reg := mocks.NewMockBackendRegistry(ctrl)
	reg.EXPECT().List(gomock.Any()).Return(backends).AnyTimes()
	reg.EXPECT().Get(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	reg.EXPECT().Count().Return(len(backends)).AnyTimes()
	// No expectations: a call that reaches a backend fails the test.
	backendClient := mocks.NewMockBackendClient(ctrl)

	view := aggmocks.NewMockAggregator(ctrl)
	view.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(capabilities, nil).AnyTimes()

	hash, err := callbinding.ArgumentsSHA256(json.RawMessage(`{}`))
	require.NoError(t, err)
	authMw := func(next http.Handler) http.Handler {
		withParser := mcpparser.ParsingMiddleware(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			serverID, tool, _ := strings.Cut(token, "/")
			details := map[string]any{
				"type": toolcalldetails.Type, "server": serverID, "tool": tool,
				"arguments_sha256": hash, "operation_id": "op-1",
			}
			if toolcalldetails.IsListMethod(tool) {
				details = map[string]any{"type": toolcalldetails.Type, "server": serverID, "method": tool}
			}
			claims := map[string]any{
				"iss": "https://issuer.example.com", "sub": "si-user", "jti": token,
				"exp":                   float64(time.Now().Add(time.Hour).Unix()),
				"authorization_details": []any{details},
			}
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "si-user", Claims: claims}}
			withParser.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
		})
	}
	authReg := vmcpauth.NewDefaultOutgoingAuthRegistry()
	require.NoError(t, authReg.RegisterStrategy(authtypes.StrategyTypeUnauthenticated, strategies.NewUnauthenticatedStrategy()))
	srv, err := server.New(t.Context(), &server.Config{
		Name: "si-vmcp", Host: "127.0.0.1", Port: 0, SessionTTL: 5 * time.Minute,
		SessionFactory: vmcpsession.NewSessionFactory(authReg),
		Aggregator:     view,
		AuthMiddleware: authMw,
	}, router.NewSessionRouter(&vmcp.RoutingTable{}), backendClient, reg, nil)
	require.NoError(t, err)
	handler, err := srv.Handler(t.Context())
	require.NoError(t, err)
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts.URL
}

// modernToolCall sends a Modern tools/call of tool with no arguments under a
// token bound to that call on serverID, and returns the status and body.
func modernToolCall(t *testing.T, url, serverID, tool string) (int, string) {
	t.Helper()
	return modernRequest(t, url, serverID, tool, "tools/call", `"name":"`+tool+`","arguments":{},`)
}

// modernList sends a Modern list request under a token bound to that list on
// serverID.
func modernList(t *testing.T, url, serverID, method string) (int, string) {
	t.Helper()
	return modernRequest(t, url, serverID, method, method, "")
}

func modernRequest(t *testing.T, url, serverID, bound, method, params string) (int, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` + params +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/mcp", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+serverID+"/"+bound)
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", method)
	if method == "tools/call" {
		req.Header.Set("Mcp-Name", bound)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}

// TestCallBindingReal_SignIn checks, against the real core, which call-bound
// calls of a name the view does not advertise the call-binding middleware
// lets through to the core, and that none of them reaches a backend.
func TestCallBindingReal_SignIn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		signInTools bool
		server      string
		tool        string
		wantStatus  int
		wantBody    string
	}{
		{name: "a pending server's tool gets the provider prompt", signInTools: true,
			server: "github", tool: "github_create_issue", wantStatus: http.StatusOK,
			wantBody: `provider \"gh\" requires upstream authorization`},
		{name: "a connected server's unknown tool is not found", signInTools: true,
			server: "slack", tool: "slack_missing", wantStatus: http.StatusForbidden,
			wantBody: callbinding.ReasonToolNotFound},
		{name: "a connected server's sign-in name has no sign-in pending", signInTools: true,
			server: "slack", tool: "slack_sign_in", wantStatus: http.StatusOK,
			wantBody: "No sign-in is pending for slack."},
		{name: "off: a pending server's tool is not found",
			server: "github", tool: "github_create_issue", wantStatus: http.StatusForbidden,
			wantBody: callbinding.ReasonToolNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			url := newSignInServer(t, tc.signInTools)
			status, body := modernToolCall(t, url, tc.server, tc.tool)
			require.Equal(t, tc.wantStatus, status, "body: %s", body)
			assert.Contains(t, body, tc.wantBody)
		})
	}
}

// With sign-in tools off and every backend waiting for its user, no backend
// is in the caller's view, so a list call bound to one gets the same
// server_not_found as an unknown server.
func TestCallBindingReal_SignInOffAllPendingList(t *testing.T) {
	t.Parallel()
	view := &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{}},
		Pending: map[string]*authtypes.DelegatedAuthRequiredError{
			"github": authtypes.NewDelegatedAuthRequiredError("gh", nil),
			"slack":  authtypes.NewDelegatedAuthRequiredError("sl", nil),
		},
	}
	url := newSignInServerOver(t, view)
	for _, backend := range []string{"github", "slack"} {
		status, body := modernList(t, url, backend, "tools/list")
		require.Equal(t, http.StatusForbidden, status, "body: %s", body)
		assert.Contains(t, body, callbinding.ReasonServerNotFound)
	}
}
