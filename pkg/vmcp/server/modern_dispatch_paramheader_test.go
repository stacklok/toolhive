// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestDispatchModern_ToolCallParamHeaders checks that a Modern tools/call whose
// Mcp-Param-* headers disagree with its arguments, per the called tool's
// x-mcp-header annotations, is refused with HTTP 400 / -32020 before any
// authorization check or backend call, and that a consistent call proceeds.
func TestDispatchModern_ToolCallParamHeaders(t *testing.T) {
	t.Parallel()

	tools := []vmcp.Tool{{
		Name: "deploy",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"region": map[string]any{"type": "string", mcpparser.XMCPHeaderAnnotation: "Region"},
			},
		},
	}, {
		Name:        "echo",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"input": map[string]any{"type": "string"}}},
	}}

	tests := []struct {
		name       string
		tool       string
		args       map[string]any
		header     http.Header
		listErr    error
		wantReject bool
	}{
		{"matching header proceeds", "deploy", map[string]any{"region": "eu"},
			http.Header{"Mcp-Param-Region": {"eu"}}, nil, false},
		{"mismatched header refused", "deploy", map[string]any{"region": "eu"},
			http.Header{"Mcp-Param-Region": {"us"}}, nil, true},
		{"missing header refused", "deploy", map[string]any{"region": "eu"},
			http.Header{}, nil, true},
		{"header without the argument refused", "deploy", map[string]any{},
			http.Header{"Mcp-Param-Region": {"us"}}, nil, true},
		{"tool without annotations ignores Mcp-Param headers", "echo", map[string]any{"input": "x"},
			http.Header{"Mcp-Param-Region": {"us"}}, nil, false},
		{"unadvertised tool is left to CallTool", "hidden", map[string]any{"region": "eu"},
			http.Header{"Mcp-Param-Region": {"us"}}, nil, false},
		{"failed tool list is left to CallTool", "deploy", map[string]any{"region": "eu"},
			http.Header{"Mcp-Param-Region": {"us"}}, errors.New("aggregation failed"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rawArgs, err := json.Marshal(tc.args)
			require.NoError(t, err)
			parsed := &mcpparser.ParsedMCPRequest{
				Method: "tools/call", ResourceID: tc.tool, IsRequest: true, ID: "1",
				Arguments: tc.args,
				Params:    json.RawMessage(`{"name":"` + tc.tool + `","arguments":` + string(rawArgs) + `}`),
			}
			fc := &modernFakeCore{tools: tools, listErr: tc.listErr}
			s := &Server{config: &Config{Name: testServerName, Version: testServerVersion}, core: fc, authzGateEnabled: true}

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil).WithContext(t.Context())
			for name, values := range tc.header {
				for _, v := range values {
					req.Header.Add(name, v)
				}
			}
			rec := httptest.NewRecorder()
			s.dispatchModern(rec, req, parsed)

			var body map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			if !tc.wantReject {
				assert.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
				assert.True(t, fc.callCalled, "a consistent call must reach the core")
				return
			}
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			errObj, ok := body["error"].(map[string]any)
			require.True(t, ok, "expected a JSON-RPC error, got %v", body)
			assert.Equal(t, float64(mcpparser.CodeHeaderMismatch), errObj["code"])
			data, ok := errObj["data"].(map[string]any)
			require.True(t, ok, "expected error data, got %v", errObj)
			assert.Equal(t, "Mcp-Param-Region", data["header"])
			assert.False(t, fc.checkCalled, "a mismatched call must be refused before authorization")
			assert.False(t, fc.callCalled, "a mismatched call must not reach the backend")
		})
	}
}
