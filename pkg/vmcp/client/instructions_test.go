// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestListCapabilities_LegacyInstructions verifies that ListCapabilities
// returns the instructions a Legacy backend sends in its initialize result, and
// that it initializes the backend once.
func TestListCapabilities_LegacyInstructions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		instructions string
	}{
		{name: "instructions", instructions: "Start with echo."},
		{name: "no instructions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := mcp.NewServer(&mcp.Implementation{Name: "legacy", Version: "1.0.0"},
				&mcp.ServerOptions{Instructions: tt.instructions})
			mcp.AddTool(srv, &mcp.Tool{Name: "echo"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{}, nil, nil
			})
			var initializes atomic.Int32
			srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == "initialize" {
						initializes.Add(1)
					}
					return next(ctx, method, req)
				}
			})
			// A server with sessions does not offer the Modern revision.
			backend := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
			t.Cleanup(backend.Close)
			h := newProbeClient(t)

			list, err := h.ListCapabilities(t.Context(), &vmcp.BackendTarget{
				WorkloadID: "legacy", WorkloadName: "legacy", BaseURL: backend.URL, TransportType: "streamable-http",
			})
			require.NoError(t, err)
			assert.Equal(t, tt.instructions, list.Instructions)
			assert.Len(t, list.Tools, 1)
			revision, _ := h.cachedRevision("legacy")
			assert.Equal(t, mcpparser.RevisionLegacy, revision)
			assert.Equal(t, int32(1), initializes.Load())
		})
	}
}

// TestListCapabilities_ModernInstructions verifies that ListCapabilities
// returns the instructions a Modern backend sends in its server/discover
// result, that it asks a backend it knows to be Modern once, and that
// instructions of another type than a string leave the backend Modern and its
// tools listed.
func TestListCapabilities_ModernInstructions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		instructions any
		want         string
	}{
		{name: "instructions", instructions: "Call echo once.", want: "Call echo once."},
		{name: "no instructions"},
		{name: "instructions that are not a string", instructions: map[string]any{"text": "Call echo once."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var discovers atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Header.Get("Mcp-Method") {
				case "server/discover":
					discovers.Add(1)
					id, _ := modernReq(t, r)
					discover := map[string]any{
						"capabilities":      map[string]any{"tools": map[string]any{}},
						"supportedVersions": []string{mcpparser.MCPVersionModern},
					}
					if tt.instructions != nil {
						discover["instructions"] = tt.instructions
					}
					writeModernResult(t, w, id, discover)
				case "tools/list":
					id, _ := modernReq(t, r)
					writeModernResult(t, w, id, map[string]any{
						"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}},
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(backend.Close)
			h := newProbeClient(t)

			target := &vmcp.BackendTarget{
				WorkloadID: "modern", WorkloadName: "modern", BaseURL: backend.URL, TransportType: "streamable-http",
			}
			list, err := h.ListCapabilities(t.Context(), target)
			require.NoError(t, err)
			assert.Equal(t, tt.want, list.Instructions)
			assert.Len(t, list.Tools, 1)
			revision, _ := h.cachedRevision("modern")
			assert.Equal(t, mcpparser.RevisionModern, revision)

			discovers.Store(0)
			_, err = h.ListCapabilities(t.Context(), target)
			require.NoError(t, err)
			assert.Equal(t, int32(1), discovers.Load())
		})
	}
}
