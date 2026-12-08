// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/client"
	mcptransport "github.com/stacklok/toolhive-core/mcpcompat/client/transport"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestRegression_ToolSchemaFidelity_PreservesCompositors pins that the
// ListCapabilities ingestion path preserves top-level JSON Schema compositor
// keywords (e.g. "oneOf") on a tool's input schema, and does not fabricate a
// spurious "type" field for a schema that has none at the top level (e.g. a
// oneOf-only schema).
//
// The fix landed in toolhive-core (stacklok/toolhive-core#186): its
// mcp.ToolArgumentsSchema now preserves top-level keywords outside the modeled
// fields via an Extra catch-all, and MarshalJSON emits "type" only when set. As
// of the toolhive-core bump in this repo, a raw "oneOf" in the wire JSON
// survives the SDK's JSON->mcp.Tool unmarshal through to
// conversion.ConvertToolInputSchema, and a schema without a top-level type no
// longer gains a fabricated "type":"". Closes the in-repo half of #5976.
func TestRegression_ToolSchemaFidelity_PreservesCompositors(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		var req jsonRPCRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			resp := jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"protocolVersion": "2024-11-05",
					"capabilities": {"tools": {}},
					"serverInfo": {"name": "schema-fidelity-backend", "version": "1.0.0"}
				}`),
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)

		case "tools/list":
			// tool-one has a top-level "oneOf" compositor and no top-level "type".
			// tool-two has only properties/required, also no top-level "type".
			resp := jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"tools": [
						{
							"name": "tool-one",
							"description": "a tool whose schema is a oneOf of two shapes",
							"inputSchema": {
								"oneOf": [
									{"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
									{"type": "object", "properties": {"b": {"type": "string"}}, "required": ["b"]}
								]
							}
						},
						{
							"name": "tool-two",
							"description": "a tool whose schema has properties/required but no top-level type",
							"inputSchema": {
								"properties": {"c": {"type": "string"}},
								"required": ["c"]
							}
						}
					]
				}`),
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)

		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{}`),
			})
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	h.clientFactory = func(ctx context.Context, target *vmcp.BackendTarget, _ bool) (*client.Client, error) {
		c, err := client.NewStreamableHttpClient(
			target.BaseURL,
			mcptransport.WithHTTPTimeout(30*time.Second),
		)
		if err != nil {
			return nil, err
		}
		if err := c.Start(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}

	target := &vmcp.BackendTarget{
		WorkloadID:    "schema-fidelity-backend",
		WorkloadName:  "Schema Fidelity Backend",
		BaseURL:       srv.URL,
		TransportType: "streamable-http",
	}
	// This test is about schema ingestion, not revision probing: pin Legacy
	// directly rather than relying on the fake's catch-all default arm
	// (`case default: ... Result: "{}"`) to incidentally classify it that way,
	// and skip the wasted server/discover probe round-trip.
	h.setRevision(target.WorkloadID, mcpparser.RevisionLegacy)

	caps, err := h.ListCapabilities(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, caps.Tools, 2)

	byName := make(map[string]vmcp.Tool, len(caps.Tools))
	for _, tool := range caps.Tools {
		byName[tool.Name] = tool
	}

	toolOne, ok := byName["tool-one"]
	require.True(t, ok, "tool-one must be present")
	assert.Contains(t, toolOne.InputSchema, "oneOf",
		"tool-one's projected InputSchema must still contain the oneOf compositor")
	assertNoFabricatedEmptyType(t, toolOne.InputSchema, "tool-one")

	toolTwo, ok := byName["tool-two"]
	require.True(t, ok, "tool-two must be present")
	assertNoFabricatedEmptyType(t, toolTwo.InputSchema, "tool-two")
}

// assertNoFabricatedEmptyType asserts that schema does not contain a "type"
// key with an empty string value — the fabrication produced by
// ToolArgumentsSchema.MarshalJSON unconditionally re-emitting "type": tas.Type
// for a schema that never had a top-level type in the original wire JSON.
func assertNoFabricatedEmptyType(t *testing.T, schema map[string]any, toolName string) {
	t.Helper()
	if typ, ok := schema["type"]; ok {
		assert.NotEqual(t, "", typ,
			"%s's projected InputSchema must not fabricate an empty top-level \"type\"", toolName)
	}
}

func TestRegression_ListCapabilities_PreservesTopLevelToolTitle(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req jsonRPCRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"protocolVersion": "2024-11-05",
					"capabilities": {"tools": {}},
					"serverInfo": {"name": "title-backend", "version": "1.0.0"}
				}`),
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"tools": [{
						"name": "get_weather",
						"title": "Weather Information Provider",
						"description": "Returns current weather",
						"inputSchema": {"type": "object"}
					}]
				}`),
			})
		default:
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{}`),
			})
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	h.clientFactory = func(ctx context.Context, target *vmcp.BackendTarget, _ bool) (*client.Client, error) {
		c, err := client.NewStreamableHttpClient(target.BaseURL, mcptransport.WithHTTPTimeout(30*time.Second))
		if err != nil {
			return nil, err
		}
		if err := c.Start(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}

	target := &vmcp.BackendTarget{
		WorkloadID:    "title-backend",
		WorkloadName:  "Title Backend",
		BaseURL:       srv.URL,
		TransportType: "streamable-http",
	}
	h.setRevision(target.WorkloadID, mcpparser.RevisionLegacy)

	caps, err := h.ListCapabilities(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, caps.Tools, 1)
	assert.Equal(t, "get_weather", caps.Tools[0].Name)
	assert.Equal(t, "Weather Information Provider", caps.Tools[0].Title)
	assert.Nil(t, caps.Tools[0].Annotations)
}

func TestRegression_ListCapabilities_PreservesToolMeta(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req jsonRPCRequest
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"protocolVersion": "2024-11-05",
					"capabilities": {"tools": {}},
					"serverInfo": {"name": "meta-backend", "version": "1.0.0"}
				}`),
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: json.RawMessage(`{
					"tools": [
						{
							"name": "with_meta",
							"description": "has custom meta",
							"inputSchema": {"type": "object"},
							"_meta": {"io.example/activityTitle": "Listing items"}
						},
						{
							"name": "empty_meta",
							"description": "empty meta object",
							"inputSchema": {"type": "object"},
							"_meta": {}
						},
						{
							"name": "no_meta",
							"description": "no meta field",
							"inputSchema": {"type": "object"}
						}
					]
				}`),
			})
		default:
			_ = json.NewEncoder(w).Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  json.RawMessage(`{}`),
			})
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	h.clientFactory = func(ctx context.Context, target *vmcp.BackendTarget, _ bool) (*client.Client, error) {
		c, err := client.NewStreamableHttpClient(target.BaseURL, mcptransport.WithHTTPTimeout(30*time.Second))
		if err != nil {
			return nil, err
		}
		if err := c.Start(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}

	target := &vmcp.BackendTarget{
		WorkloadID:    "meta-backend",
		WorkloadName:  "Meta Backend",
		BaseURL:       srv.URL,
		TransportType: "streamable-http",
	}
	h.setRevision(target.WorkloadID, mcpparser.RevisionLegacy)

	caps, err := h.ListCapabilities(context.Background(), target)
	require.NoError(t, err)
	require.Len(t, caps.Tools, 3)

	byName := map[string]vmcp.Tool{}
	for _, tool := range caps.Tools {
		byName[tool.Name] = tool
	}
	assert.Equal(t, map[string]any{"io.example/activityTitle": "Listing items"}, byName["with_meta"].Meta)
	assert.Nil(t, byName["empty_meta"].Meta)
	assert.Nil(t, byName["no_meta"].Meta)
}
