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

// A call-bound list for a backend that offers the caller nothing gets the same
// server_not_found answer, whether the backend is pending (its user has not
// connected the provider) or the server name is unknown.
func TestCallBindingReal_ListForBackendOfferingNothing(t *testing.T) {
	t.Parallel()
	view := &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{}},
		Pending: map[string]*authtypes.DelegatedAuthRequiredError{
			"github": authtypes.NewDelegatedAuthRequiredError("gh", nil),
			"slack":  authtypes.NewDelegatedAuthRequiredError("sl", nil),
		},
	}
	url := newPendingViewServer(t, view)
	for _, backend := range []string{"github", "slack", "no-such-server"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			status, body := pendingListRequest(t, url, backend, "tools/list")
			require.Equal(t, http.StatusForbidden, status, "body: %s", body)

			var parsed struct {
				Error struct {
					Data struct {
						Reason string `json:"reason"`
					} `json:"data"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal([]byte(body), &parsed), "body: %s", body)
			assert.Equal(t, callbinding.ReasonServerNotFound, parsed.Error.Data.Reason)
		})
	}
}

// newPendingViewServer builds a vMCP over view through server.New, whose
// backend client fails the test if any call reaches a backend, and whose
// authentication maps a bearer token "<server>/<method>" to the claims of a
// token bound to a list call of that method on that server.
func newPendingViewServer(t *testing.T, capabilities *aggregator.AggregatedCapabilities) string {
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

	authMw := func(next http.Handler) http.Handler {
		withParser := mcpparser.ParsingMiddleware(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			serverID, method, _ := strings.Cut(token, "/")
			claims := map[string]any{
				"iss": "https://issuer.example.com", "sub": "pending-user", "jti": token,
				"exp": float64(time.Now().Add(time.Hour).Unix()),
				"authorization_details": []any{map[string]any{
					"type": toolcalldetails.Type, "server": serverID, "method": method,
				}},
			}
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "pending-user", Claims: claims}}
			withParser.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
		})
	}
	authReg := vmcpauth.NewDefaultOutgoingAuthRegistry()
	require.NoError(t, authReg.RegisterStrategy(authtypes.StrategyTypeUnauthenticated, strategies.NewUnauthenticatedStrategy()))
	srv, err := server.New(t.Context(), &server.Config{
		Name: "pending-vmcp", Host: "127.0.0.1", Port: 0, SessionTTL: 5 * time.Minute,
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

// pendingListRequest sends a Modern list request under a token bound to that
// list on serverID, and returns the status and body.
func pendingListRequest(t *testing.T, url, serverID, method string) (int, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":{` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/mcp", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+serverID+"/"+method)
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", method)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}
