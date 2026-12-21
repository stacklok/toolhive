// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpmcp "github.com/stacklok/toolhive-core/mcpcompat/mcp"
	mcpserver "github.com/stacklok/toolhive-core/mcpcompat/server"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
)

// listMethods are the four enumeration methods ListExclusions can suppress.
var listMethods = []string{"tools/list", "prompts/list", "resources/list", "resources/templates/list"}

// methodCounter records how many times a backend received each JSON-RPC method.
type methodCounter struct {
	mu    sync.Mutex
	calls map[string]int
}

func newMethodCounter() *methodCounter {
	return &methodCounter{calls: make(map[string]int)}
}

func (m *methodCounter) add(method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[method]++
}

func (m *methodCounter) count(method string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[method]
}

// startAllKindsLegacyBackend stands up a real Legacy MCP server advertising one
// tool, prompt, resource, and resource template, each named with prefix so
// several backends can aggregate without colliding, and counts every method it
// receives. It answers server/discover with -32601, so the client classifies it
// as Legacy.
func startAllKindsLegacyBackend(t *testing.T, prefix string) (string, *methodCounter) {
	t.Helper()

	srv := mcpserver.NewMCPServer("all-kinds", "1.0.0")
	srv.AddTool(mcpmcp.NewTool(prefix+"echo"),
		func(context.Context, mcpmcp.CallToolRequest) (*mcpmcp.CallToolResult, error) {
			return &mcpmcp.CallToolResult{}, nil
		})
	srv.AddPrompt(mcpmcp.NewPrompt(prefix+"review"),
		func(context.Context, mcpmcp.GetPromptRequest) (*mcpmcp.GetPromptResult, error) {
			return &mcpmcp.GetPromptResult{}, nil
		})
	srv.AddResource(mcpmcp.Resource{URI: "file:///" + prefix + "readme.txt", Name: prefix + "readme"},
		func(context.Context, mcpmcp.ReadResourceRequest) ([]mcpmcp.ResourceContents, error) {
			return nil, nil
		})
	srv.AddResourceTemplate(
		mcpmcp.ResourceTemplate{URITemplate: "file:///" + prefix + "logs/{date}.txt", Name: prefix + "log"},
		func(context.Context, mcpmcp.ReadResourceRequest) ([]mcpmcp.ResourceContents, error) {
			return nil, nil
		})

	counter := newMethodCounter()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var msg struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(raw, &msg); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		counter.add(msg.Method)
		resp := srv.HandleMessage(r.Context(), raw)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, counter
}

// startAllKindsModernBackend stands up a fake Modern (2026-07-28) backend whose
// server/discover advertises tools, resources, and prompts, and which answers
// each list method with one item. It counts every method it receives.
func startAllKindsModernBackend(t *testing.T) (string, *methodCounter) {
	t.Helper()

	counter := newMethodCounter()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.Header.Get("Mcp-Method")
		counter.add(method)
		id, _ := modernReq(t, r)
		switch method {
		case "server/discover":
			writeModernResult(t, w, id, map[string]any{
				"capabilities": map[string]any{
					"tools": map[string]any{}, "resources": map[string]any{}, "prompts": map[string]any{},
				},
				"supportedVersions": []string{"2026-07-28", "2025-11-25"},
			})
		case "tools/list":
			writeModernResult(t, w, id, map[string]any{
				"tools": []any{map[string]any{"name": "echo", "inputSchema": map[string]any{"type": "object"}}},
			})
		case "prompts/list":
			writeModernResult(t, w, id, map[string]any{"prompts": []any{map[string]any{"name": "review"}}})
		case "resources/list":
			writeModernResult(t, w, id, map[string]any{
				"resources": []any{map[string]any{"uri": "file:///readme.txt", "name": "readme"}},
			})
		case "resources/templates/list":
			writeModernResult(t, w, id, map[string]any{
				"resourceTemplates": []any{map[string]any{"uriTemplate": "file:///logs/{date}.txt", "name": "log"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return ts.URL, counter
}

// excludedMethods maps ListExclusions to the set of list methods it suppresses.
func excludedMethods(e vmcp.ListExclusions) map[string]bool {
	return map[string]bool{
		"tools/list":               e.Tools,
		"prompts/list":             e.Prompts,
		"resources/list":           e.Resources,
		"resources/templates/list": e.ResourceTemplates,
	}
}

// TestListCapabilities_ListExclusions verifies that each excluded list kind is
// never requested from the backend, on both the Legacy and Modern enumeration
// paths and across repeated listing (a refresh), while every kind that is not
// excluded is still listed and returned.
func TestListCapabilities_ListExclusions(t *testing.T) {
	t.Parallel()

	backends := []struct {
		name    string
		start   func(t *testing.T) (string, *methodCounter)
		wantRev mcpparser.Revision
	}{
		{
			name: "legacy",
			start: func(t *testing.T) (string, *methodCounter) {
				t.Helper()
				return startAllKindsLegacyBackend(t, "")
			},
			wantRev: mcpparser.RevisionLegacy,
		},
		{name: "modern", start: startAllKindsModernBackend, wantRev: mcpparser.RevisionModern},
	}

	exclusions := []struct {
		name       string
		exclusions vmcp.ListExclusions
	}{
		{name: "none", exclusions: vmcp.ListExclusions{}},
		{name: "tools", exclusions: vmcp.ListExclusions{Tools: true}},
		{name: "prompts", exclusions: vmcp.ListExclusions{Prompts: true}},
		{name: "resources only", exclusions: vmcp.ListExclusions{Resources: true}},
		{name: "resource templates only", exclusions: vmcp.ListExclusions{ResourceTemplates: true}},
		{
			name:       "all but tools",
			exclusions: vmcp.ListExclusions{Prompts: true, Resources: true, ResourceTemplates: true},
		},
		{
			// Only the handshake (initialize or server/discover) remains; listing
			// must still succeed with an empty capability list.
			name:       "all",
			exclusions: vmcp.ListExclusions{Tools: true, Prompts: true, Resources: true, ResourceTemplates: true},
		},
	}

	for _, be := range backends {
		for _, ex := range exclusions {
			t.Run(be.name+"/"+ex.name, func(t *testing.T) {
				t.Parallel()

				url, counter := be.start(t)
				h := newProbeClient(t)
				target := &vmcp.BackendTarget{
					WorkloadID:     "all-kinds",
					WorkloadName:   "all-kinds",
					BaseURL:        url,
					TransportType:  "streamable-http",
					ListExclusions: ex.exclusions,
				}

				// List twice: the second call is the refresh path and must honor
				// the exclusions as well.
				var caps *vmcp.CapabilityList
				for range 2 {
					var err error
					caps, err = h.ListCapabilities(context.Background(), target)
					require.NoError(t, err)
				}

				rev, ok := h.cachedRevision(target.WorkloadID)
				require.True(t, ok)
				require.Equal(t, be.wantRev, rev)

				excluded := excludedMethods(ex.exclusions)
				for _, method := range listMethods {
					if excluded[method] {
						assert.Zero(t, counter.count(method), "excluded %s must never be requested", method)
					} else {
						assert.Equal(t, 2, counter.count(method), "%s must be requested on every listing", method)
					}
				}

				assert.Equal(t, ex.exclusions.Tools, len(caps.Tools) == 0, "tools")
				assert.Equal(t, ex.exclusions.Prompts, len(caps.Prompts) == 0, "prompts")
				assert.Equal(t, ex.exclusions.Resources, len(caps.Resources) == 0, "resources")
				assert.Equal(t, ex.exclusions.ResourceTemplates, len(caps.ResourceTemplates) == 0, "resource templates")
			})
		}
	}
}

// TestAggregateCapabilities_ListExclusionsArePerBackend aggregates two real
// backends, one with exclusions and one without. For each kind, it verifies
// that the excluding backend never receives the excluded list request and adds
// neither descriptors nor routes for that kind, while the other backend is
// listed and routed in full.
func TestAggregateCapabilities_ListExclusionsArePerBackend(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		exclusions vmcp.ListExclusions
	}{
		{name: "tools", exclusions: vmcp.ListExclusions{Tools: true}},
		{name: "prompts", exclusions: vmcp.ListExclusions{Prompts: true}},
		{name: "resources", exclusions: vmcp.ListExclusions{Resources: true}},
		{name: "resource templates", exclusions: vmcp.ListExclusions{ResourceTemplates: true}},
		{
			name:       "all but tools",
			exclusions: vmcp.ListExclusions{Prompts: true, Resources: true, ResourceTemplates: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			excludingURL, excludingCounter := startAllKindsLegacyBackend(t, "a_")
			plainURL, plainCounter := startAllKindsLegacyBackend(t, "b_")

			backends := []vmcp.Backend{
				{
					ID: "excluding", Name: "excluding", BaseURL: excludingURL, TransportType: "streamable-http",
					HealthStatus: vmcp.BackendHealthy, ListExclusions: tt.exclusions,
				},
				{
					ID: "plain", Name: "plain", BaseURL: plainURL, TransportType: "streamable-http",
					HealthStatus: vmcp.BackendHealthy,
				},
			}

			agg := aggregator.NewDefaultAggregator(newProbeClient(t), aggregator.NewPrefixConflictResolver(""), nil, nil)
			result, err := agg.AggregateCapabilities(context.Background(), backends)
			require.NoError(t, err)

			excluded := excludedMethods(tt.exclusions)
			for _, method := range listMethods {
				assert.Equal(t, 1, plainCounter.count(method), "plain backend must receive %s", method)
				if excluded[method] {
					assert.Zero(t, excludingCounter.count(method), "excluding backend must never receive %s", method)
				} else {
					assert.Equal(t, 1, excludingCounter.count(method), "excluding backend must still receive %s", method)
				}
			}

			wantIDs := func(isExcluded bool) []string {
				if isExcluded {
					return []string{"plain"}
				}
				return []string{"excluding", "plain"}
			}
			rt := result.RoutingTable
			kinds := []struct {
				name        string
				excluded    bool
				routes      []string
				descriptors []string
			}{
				{"tools", tt.exclusions.Tools, routeBackendIDs(rt.Tools),
					backendIDsOf(result.Tools, func(c vmcp.Tool) string { return c.BackendID })},
				{"prompts", tt.exclusions.Prompts, routeBackendIDs(rt.Prompts),
					backendIDsOf(result.Prompts, func(c vmcp.Prompt) string { return c.BackendID })},
				{"resources", tt.exclusions.Resources, routeBackendIDs(rt.Resources),
					backendIDsOf(result.Resources, func(c vmcp.Resource) string { return c.BackendID })},
				{"resource templates", tt.exclusions.ResourceTemplates, routeBackendIDs(rt.ResourceTemplates),
					backendIDsOf(result.ResourceTemplates, func(c vmcp.ResourceTemplate) string { return c.BackendID })},
			}
			for _, k := range kinds {
				assert.ElementsMatch(t, wantIDs(k.excluded), k.routes, "%s routes", k.name)
				assert.ElementsMatch(t, wantIDs(k.excluded), k.descriptors, "%s descriptors", k.name)
			}
		})
	}
}

// routeBackendIDs returns the backend ID of every route in a routing-table map.
func routeBackendIDs(targets map[string]*vmcp.BackendTarget) []string {
	ids := make([]string, 0, len(targets))
	for _, target := range targets {
		ids = append(ids, target.WorkloadID)
	}
	return ids
}

// backendIDsOf returns the backend ID of every aggregated descriptor.
func backendIDsOf[T any](items []T, backendID func(T) string) []string {
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, backendID(item))
	}
	return ids
}
