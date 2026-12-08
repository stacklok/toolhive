// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mcpmcp "github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// modernReq decodes a Modern JSON-RPC request, reading the body exactly once
// (callers must not read r.Body separately) and returning the id and cursor.
func modernReq(t *testing.T, r *http.Request) (id any, cursor string) {
	t.Helper()
	body, err := readAll(t, r)
	require.NoError(t, err)
	var req struct {
		ID     any `json:"id"`
		Params struct {
			Cursor string `json:"cursor"`
		} `json:"params"`
	}
	require.NoError(t, json.Unmarshal(body, &req))
	return req.ID, req.Params.Cursor
}

// writeModernResult writes a Modern JSON-RPC success envelope for the given
// request id, wrapping result under a "complete" resultType.
func writeModernResult(t *testing.T, w http.ResponseWriter, id any, result map[string]any) {
	t.Helper()
	if result["resultType"] == nil {
		result["resultType"] = "complete"
	}
	out, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	require.NoError(t, err)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// TestModernEnumerate_Pagination verifies tools/list follows nextCursor across
// pages and aggregates every tool (no page-1 truncation, #5851).
func TestModernEnumerate_Pagination(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "tools/list", r.Header.Get("Mcp-Method"))
		id, cursor := modernReq(t, r)
		if cursor == "" {
			writeModernResult(t, w, id, map[string]any{
				"tools":      []any{map[string]any{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
				"nextCursor": "page2",
			})
			return
		}
		require.Equal(t, "page2", cursor)
		writeModernResult(t, w, id, map[string]any{
			"tools": []any{map[string]any{"name": "t2", "inputSchema": map[string]any{"type": "object"}}},
		})
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}
	caps := &mcpmcp.ServerCapabilities{Tools: &struct {
		ListChanged bool `json:"listChanged,omitempty"`
	}{}}

	list, err := h.modernEnumerate(context.Background(), target, caps)
	require.NoError(t, err)
	require.Len(t, list.Tools, 2, "both pages must aggregate")
	assert.Equal(t, "t1", list.Tools[0].Name)
	assert.Equal(t, "t2", list.Tools[1].Name)
	assert.Equal(t, "b", list.Tools[0].BackendID)
}

// TestModernEnumerate_UndecodableItems verifies the per-item tolerance of the
// Modern list path: an item the compat types cannot decode (a wrongly typed
// field) or a JSON null item is skipped and every other item on the page is
// kept, for tools and for the optional lists that share modernListAll. A list
// field that is not an array is a protocol-level fault and still fails the
// enumeration. Without per-item decoding, one bad item hides every other item
// the backend advertises.
func TestModernEnumerate_UndecodableItems(t *testing.T) {
	t.Parallel()

	goodTool := func(name string) map[string]any {
		return map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}}
	}
	toolNames := func(l *vmcp.CapabilityList) []string {
		names := make([]string, 0, len(l.Tools))
		for _, tool := range l.Tools {
			names = append(names, tool.Name)
		}
		return names
	}

	tests := []struct {
		name string
		// "<Mcp-Method>" (first page) or "<Mcp-Method>@<cursor>" -> result; a request
		// with no entry gets an empty list.
		results map[string]map[string]any
		wantErr string
		check   func(t *testing.T, l *vmcp.CapabilityList)
	}{
		{
			name: "undecodable tool is skipped and its neighbours kept",
			results: map[string]map[string]any{"tools/list": {"tools": []any{
				goodTool("t1"),
				map[string]any{"name": "bad", "description": 123},
				goodTool("t3"),
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				assert.Equal(t, []string{"t1", "t3"}, toolNames(l))
			},
		},
		{
			name: "null tool is skipped",
			results: map[string]map[string]any{"tools/list": {"tools": []any{
				goodTool("t1"), nil, goodTool("t3"),
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				assert.Equal(t, []string{"t1", "t3"}, toolNames(l))
			},
		},
		{
			name: "undecodable resource is skipped",
			results: map[string]map[string]any{"resources/list": {"resources": []any{
				map[string]any{"name": "r1", "uri": "file:///r1"},
				map[string]any{"name": 123, "uri": "file:///bad"},
				map[string]any{"name": "r3", "uri": "file:///r3"},
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				require.Len(t, l.Resources, 2)
				assert.Equal(t, "file:///r1", l.Resources[0].URI)
				assert.Equal(t, "file:///r3", l.Resources[1].URI)
			},
		},
		{
			name: "undecodable prompt is skipped",
			results: map[string]map[string]any{"prompts/list": {"prompts": []any{
				map[string]any{"name": "p1"},
				map[string]any{"name": "bad", "description": 123},
				map[string]any{"name": "p3"},
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				require.Len(t, l.Prompts, 2)
				assert.Equal(t, "p1", l.Prompts[0].Name)
				assert.Equal(t, "p3", l.Prompts[1].Name)
			},
		},
		{
			name: "undecodable resource template is skipped",
			results: map[string]map[string]any{"resources/templates/list": {"resourceTemplates": []any{
				map[string]any{"name": "rt1", "uriTemplate": "file:///{a}"},
				map[string]any{"name": 123, "uriTemplate": "file:///{bad}"},
				map[string]any{"name": "rt3", "uriTemplate": "file:///{c}"},
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				require.Len(t, l.ResourceTemplates, 2)
				assert.Equal(t, "file:///{a}", l.ResourceTemplates[0].URITemplate)
				assert.Equal(t, "file:///{c}", l.ResourceTemplates[1].URITemplate)
			},
		},
		{
			name: "page where every item is bad yields an empty list, not an error",
			results: map[string]map[string]any{"tools/list": {"tools": []any{
				map[string]any{"name": "bad1", "description": 123},
				nil,
				map[string]any{"name": "bad3", "description": 123},
			}}},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				assert.Empty(t, l.Tools)
			},
		},
		{
			name: "bad items do not stop pagination and later pages are kept",
			results: map[string]map[string]any{
				"tools/list": {
					"tools":      []any{goodTool("t1"), map[string]any{"name": "bad", "description": 123}},
					"nextCursor": "c2",
				},
				"tools/list@c2": {
					"tools": []any{map[string]any{"name": "bad", "description": 123}, goodTool("t3")},
				},
			},
			check: func(t *testing.T, l *vmcp.CapabilityList) {
				t.Helper()
				assert.Equal(t, []string{"t1", "t3"}, toolNames(l))
			},
		},
		{
			name:    "tools field that is not an array fails the enumeration",
			results: map[string]map[string]any{"tools/list": {"tools": "not-an-array"}},
			wantErr: "decoding tools from tools/list",
		},
	}

	emptyLists := map[string]string{
		"tools/list":               "tools",
		"resources/list":           "resources",
		"resources/templates/list": "resourceTemplates",
		"prompts/list":             "prompts",
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, cursor := modernReq(t, r)
				method := r.Header.Get("Mcp-Method")
				key := method
				if cursor != "" {
					key += "@" + cursor
				}
				result, ok := tt.results[key]
				if !ok {
					result = map[string]any{emptyLists[method]: []any{}}
				}
				writeModernResult(t, w, id, result)
			}))
			t.Cleanup(srv.Close)

			h := newProbeClient(t)
			target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

			list, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			tt.check(t, list)
		})
	}
}

// TestItemIdentifier verifies the identifier logged for a skipped item: the name
// when it is a string, else the uri, decoded per key so one wrongly typed field
// does not hide the other.
func TestItemIdentifier(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "name wins over uri", raw: `{"name":"n","uri":"file:///u"}`, want: "n"},
		{name: "uri when there is no name", raw: `{"uri":"file:///u"}`, want: "file:///u"},
		{name: "wrongly typed name falls back to uri", raw: `{"name":123,"uri":"file:///u"}`, want: "file:///u"},
		{name: "wrongly typed uri still yields the name", raw: `{"name":"n","uri":123}`, want: "n"},
		{name: "neither field is a string", raw: `{"name":123,"uri":[]}`, want: ""},
		{name: "neither field present", raw: `{"description":"d"}`, want: ""},
		{name: "item that is not an object", raw: `"just-a-string"`, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, itemIdentifier(json.RawMessage(tt.raw)))
		})
	}
}

// TestModernEnumerate_GatesOnFlags verifies only advertised capabilities are
// enumerated: a backend advertising only Tools is never asked for resources or
// prompts.
func TestModernEnumerate_GatesOnFlags(t *testing.T) {
	t.Parallel()

	var toolsList, otherList atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Method") == "tools/list" {
			toolsList.Add(1)
		} else {
			otherList.Add(1)
		}
		id, _ := modernReq(t, r)
		writeModernResult(t, w, id, map[string]any{"tools": []any{}})
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}
	caps := &mcpmcp.ServerCapabilities{Tools: &struct {
		ListChanged bool `json:"listChanged,omitempty"`
	}{}}

	_, err := h.modernEnumerate(context.Background(), target, caps)
	require.NoError(t, err)

	assert.Equal(t, int32(1), toolsList.Load(), "tools advertised: listed once")
	assert.Zero(t, otherList.Load(), "resources/prompts not advertised: must not be listed")
}

// TestModernEnumerate_NilCapsEmpty verifies nil caps (a -3202x backend) yields
// an empty list with no list calls at all.
func TestModernEnumerate_NilCapsEmpty(t *testing.T) {
	t.Parallel()

	var called atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Store(true)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	list, err := h.modernEnumerate(context.Background(), target, nil)
	require.NoError(t, err)
	assert.Empty(t, list.Tools)
	assert.Empty(t, list.Resources)
	assert.Empty(t, list.Prompts)
	assert.False(t, called.Load(), "nil caps must not issue any list request")
}

// modernCapsAll builds ServerCapabilities advertising tools, resources, and
// prompts so every optional */list is triggered during enumeration.
func modernCapsAll() *mcpmcp.ServerCapabilities {
	return &mcpmcp.ServerCapabilities{
		Tools: &struct {
			ListChanged bool `json:"listChanged,omitempty"`
		}{},
		Resources: &struct {
			Subscribe   bool `json:"subscribe,omitempty"`
			ListChanged bool `json:"listChanged,omitempty"`
		}{},
		Prompts: &struct {
			ListChanged bool `json:"listChanged,omitempty"`
		}{},
	}
}

// TestModernEnumerate_TransientResourceTemplatesDegrades verifies that a
// transient (HTTP 429) resources/templates/list — the backend alive but
// rate-limited — degrades to an empty template list instead of failing the whole
// enumeration (issue #6347: the 429 was mis-classified as ErrBackendUnavailable,
// flapping the backend unhealthy).
func TestModernEnumerate_TransientResourceTemplatesDegrades(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := modernReq(t, r)
		switch r.Header.Get("Mcp-Method") {
		case "tools/list":
			writeModernResult(t, w, id, map[string]any{
				"tools": []any{map[string]any{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
			})
		case "resources/list":
			writeModernResult(t, w, id, map[string]any{
				"resources": []any{map[string]any{"name": "r1", "uri": "file:///r1"}},
			})
		case "resources/templates/list":
			w.WriteHeader(http.StatusTooManyRequests)
		case "prompts/list":
			writeModernResult(t, w, id, map[string]any{
				"prompts": []any{map[string]any{"name": "p1"}},
			})
		default:
			t.Fatalf("unexpected method %q", r.Header.Get("Mcp-Method"))
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	list, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
	require.NoError(t, err, "a transient resources/templates/list must not fail enumeration")
	assert.NotEmpty(t, list.Tools, "tools/list must still succeed")
	assert.NotEmpty(t, list.Resources, "resources/list must still succeed")
	assert.Empty(t, list.ResourceTemplates, "transient templates/list must degrade to an empty list")
	assert.Equal(t, []string{"resources/templates/list"}, list.UnavailableLists,
		"only the transient list is reported unavailable: its items are unknown, not absent")
	assert.NotEmpty(t, list.Prompts, "prompts/list must still succeed")
}

// TestModernEnumerate_TransientResourcesDegrades verifies that a transient
// (HTTP 429) resources/list degrades to an empty resources list while tools,
// templates, and prompts still enumerate (issue #6347).
func TestModernEnumerate_TransientResourcesDegrades(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := modernReq(t, r)
		switch r.Header.Get("Mcp-Method") {
		case "tools/list":
			writeModernResult(t, w, id, map[string]any{
				"tools": []any{map[string]any{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
			})
		case "resources/list":
			w.WriteHeader(http.StatusTooManyRequests)
		case "resources/templates/list":
			writeModernResult(t, w, id, map[string]any{
				"resourceTemplates": []any{map[string]any{"name": "tpl1", "uriTemplate": "file:///tpl-{x}"}},
			})
		case "prompts/list":
			writeModernResult(t, w, id, map[string]any{
				"prompts": []any{map[string]any{"name": "p1"}},
			})
		default:
			t.Fatalf("unexpected method %q", r.Header.Get("Mcp-Method"))
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	list, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
	require.NoError(t, err, "a transient resources/list must not fail enumeration")
	assert.NotEmpty(t, list.Tools, "tools/list must still succeed")
	assert.Empty(t, list.Resources, "transient resources/list must degrade to an empty list")
	assert.Equal(t, []string{"resources/list"}, list.UnavailableLists,
		"only the transient list is reported unavailable: its items are unknown, not absent")
	assert.NotEmpty(t, list.ResourceTemplates, "resources/templates/list must still succeed")
	assert.NotEmpty(t, list.Prompts, "prompts/list must still succeed")
}

// TestModernEnumerate_TransientPromptsDegrades verifies that a transient
// (HTTP 429) prompts/list degrades to an empty prompts list while tools,
// resources, and templates still enumerate (issue #6347).
func TestModernEnumerate_TransientPromptsDegrades(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := modernReq(t, r)
		switch r.Header.Get("Mcp-Method") {
		case "tools/list":
			writeModernResult(t, w, id, map[string]any{
				"tools": []any{map[string]any{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
			})
		case "resources/list":
			writeModernResult(t, w, id, map[string]any{
				"resources": []any{map[string]any{"name": "r1", "uri": "file:///r1"}},
			})
		case "resources/templates/list":
			writeModernResult(t, w, id, map[string]any{
				"resourceTemplates": []any{map[string]any{"name": "tpl1", "uriTemplate": "file:///tpl-{x}"}},
			})
		case "prompts/list":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			t.Fatalf("unexpected method %q", r.Header.Get("Mcp-Method"))
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	list, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
	require.NoError(t, err, "a transient prompts/list must not fail enumeration")
	assert.NotEmpty(t, list.Tools, "tools/list must still succeed")
	assert.NotEmpty(t, list.Resources, "resources/list must still succeed")
	assert.NotEmpty(t, list.ResourceTemplates, "resources/templates/list must still succeed")
	assert.Empty(t, list.Prompts, "transient prompts/list must degrade to an empty list")
	assert.Equal(t, []string{"prompts/list"}, list.UnavailableLists,
		"only the transient list is reported unavailable: its items are unknown, not absent")
}

// TestModernEnumerate_TransientToolsFatal is the inverse protection for issue
// #6347: a transient (HTTP 429) tools/list is NOT degraded — tools are a
// required capability, so a rate-limited tools/list must still fail the whole
// enumeration as ErrBackendUnavailable. This guards against an over-broad fix
// that degrades every */list (which would silently drop a backend's tools and
// slip past the three degrade-tests above).
func TestModernEnumerate_TransientToolsFatal(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Mcp-Method") {
		case "tools/list":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			// Only reachable if tools/list were ever degraded; return an empty
			// result so the enumeration would otherwise complete.
			id, _ := modernReq(t, r)
			writeModernResult(t, w, id, map[string]any{})
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	_, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
	require.Error(t, err, "a transient tools/list must still fail enumeration")
	require.True(t, errors.Is(err, vmcp.ErrBackendUnavailable),
		"a transient tools/list must surface as ErrBackendUnavailable, not degrade")
}

// TestModernEnumerate_MethodNotFoundIsNotUnavailable verifies that an optional
// list a backend does not implement (-32601) degrades to an empty list without
// being reported unavailable: the backend has none of those items, so the
// empty list is the answer, unlike after a transient failure.
func TestModernEnumerate_MethodNotFoundIsNotUnavailable(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := modernReq(t, r)
		switch r.Header.Get("Mcp-Method") {
		case "tools/list":
			writeModernResult(t, w, id, map[string]any{
				"tools": []any{map[string]any{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
			})
		case "resources/list", "resources/templates/list", "prompts/list":
			out, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": id,
				"error": map[string]any{"code": -32601, "message": "method not found"},
			})
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(out)
		default:
			t.Fatalf("unexpected method %q", r.Header.Get("Mcp-Method"))
		}
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}

	list, err := h.modernEnumerate(context.Background(), target, modernCapsAll())
	require.NoError(t, err)
	assert.NotEmpty(t, list.Tools)
	assert.Empty(t, list.Prompts)
	assert.Empty(t, list.UnavailableLists, "a list the backend does not implement is not unavailable")
}

// failingTransport fails every request with err before any network I/O, as an
// outgoing auth round tripper does when the strategy cannot read a credential.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// TestModernListOptional_NamesDelegatedCredentialFailure pins that an optional
// list whose request fails on a delegated credential read still degrades to an
// empty list, as any transient send failure does, but logs the credential
// failure rather than reporting the list as transiently unavailable.
//
//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestModernListOptional_NamesDelegatedCredentialFailure(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		wantLog []string
	}{
		{
			name:    "authorization required",
			err:     authtypes.NewDelegatedAuthRequiredError("github", nil),
			wantLog: []string{"failed on a delegated credential read", `provider \"github\" requires upstream authorization`},
		},
		{
			name:    "unavailable",
			err:     authtypes.ErrDelegatedCredentialUnavailable,
			wantLog: []string{"failed on a delegated credential read", "upstream credential unavailable"},
		},
		{
			name:    "other send failure",
			err:     errors.New("connection refused"),
			wantLog: []string{"transiently unavailable", "connection refused"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { slog.SetDefault(prev) })

			hc := &http.Client{Transport: failingTransport{
				err: fmt.Errorf("authentication failed for backend b: %w", tt.err),
			}}
			got, unavailable, err := modernListOptional[mcpmcp.Prompt](
				t.Context(), hc, "http://backend.example/mcp", "prompts/list", "prompts", "b", true,
			)
			require.NoError(t, err, "the list degrades as before")
			assert.Empty(t, got)
			assert.True(t, unavailable, "the items are unknown, not absent")
			for _, want := range tt.wantLog {
				assert.Contains(t, buf.String(), want)
			}
		})
	}
}

func TestModernEnumerate_PreservesToolMeta(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "tools/list", r.Header.Get("Mcp-Method"))
		id, _ := modernReq(t, r)
		writeModernResult(t, w, id, map[string]any{
			"tools": []any{
				map[string]any{
					"name":        "with_meta",
					"inputSchema": map[string]any{"type": "object"},
					"_meta":       map[string]any{"io.example/activityTitle": "Listing items"},
				},
				map[string]any{
					"name":        "empty_meta",
					"inputSchema": map[string]any{"type": "object"},
					"_meta":       map[string]any{},
				},
				map[string]any{
					"name":        "no_meta",
					"inputSchema": map[string]any{"type": "object"},
				},
			},
		})
	}))
	t.Cleanup(srv.Close)

	h := newProbeClient(t)
	target := &vmcp.BackendTarget{WorkloadID: "b", BaseURL: srv.URL, TransportType: "streamable-http"}
	caps := &mcpmcp.ServerCapabilities{Tools: &struct {
		ListChanged bool `json:"listChanged,omitempty"`
	}{}}

	list, err := h.modernEnumerate(context.Background(), target, caps)
	require.NoError(t, err)
	require.Len(t, list.Tools, 3)

	byName := map[string]vmcp.Tool{}
	for _, tool := range list.Tools {
		byName[tool.Name] = tool
	}
	assert.Equal(t, map[string]any{"io.example/activityTitle": "Listing items"}, byName["with_meta"].Meta)
	assert.Nil(t, byName["empty_meta"].Meta)
	assert.Nil(t, byName["no_meta"].Meta)
}
