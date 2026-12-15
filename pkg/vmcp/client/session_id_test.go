// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpserver "github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
)

// TestHTTPBackendClient_BackendSessionIDLength verifies the per-request backend
// client accepts a backend-assigned Mcp-Session-Id up to
// vmcp.MaxBackendSessionIDLength and fails the request when the backend assigns
// a longer one, as the session connector does.
func TestHTTPBackendClient_BackendSessionIDLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		sessionID string
		wantErr   bool
	}{
		{name: "exactly at the limit", sessionID: strings.Repeat("a", vmcp.MaxBackendSessionIDLength)},
		{name: "one byte over the limit", sessionID: strings.Repeat("a", vmcp.MaxBackendSessionIDLength+1), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mcpServer := mcpserver.NewMCPServer("session-id-backend", "1.0.0")
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
					return
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "Failed to read request", http.StatusBadRequest)
					return
				}
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(raw, &probe) == nil && probe.Method == "initialize" {
					w.Header().Set("Mcp-Session-Id", tt.sessionID)
				}
				w.Header().Set("Content-Type", "application/json")
				resp := mcpServer.HandleMessage(r.Context(), raw)
				if resp == nil {
					w.WriteHeader(http.StatusAccepted)
					return
				}
				body, err := json.Marshal(resp)
				if err != nil {
					http.Error(w, "Failed to marshal response", http.StatusInternalServerError)
					return
				}
				_, _ = w.Write(body)
			})
			server := httptest.NewServer(handler)
			t.Cleanup(server.Close)

			registry := auth.NewDefaultOutgoingAuthRegistry()
			require.NoError(t, registry.RegisterStrategy("unauthenticated", &strategies.UnauthenticatedStrategy{}))
			backendClient, err := NewHTTPBackendClient(registry)
			require.NoError(t, err)

			_, err = backendClient.ListCapabilities(t.Context(), &vmcp.BackendTarget{
				WorkloadID:    "session-id-backend",
				WorkloadName:  "session-id-backend",
				BaseURL:       server.URL,
				TransportType: "streamable-http",
			})
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "Mcp-Session-Id")
				return
			}
			require.NoError(t, err)
		})
	}
}
