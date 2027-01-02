// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

const wantSignInMeta = `{"com.stacklok.toolhive/sign_in":{"server":"s","provider":"p"}}`

func signInTool() vmcp.Tool {
	return vmcp.Tool{
		Name: "s_sign_in", BackendID: "s", InputSchema: map[string]any{"type": "object"},
		SignIn: &vmcp.SignInMarker{Server: "s", Provider: "p"},
	}
}

func plainTool() vmcp.Tool {
	return vmcp.Tool{Name: "plain", BackendID: "s", InputSchema: map[string]any{"type": "object"}}
}

// metaOf returns the raw _meta of a marshaled tool, or "" when the key is absent.
func metaOf(t *testing.T, raw []byte) string {
	t.Helper()
	var decoded struct {
		Meta json.RawMessage `json:"_meta"`
	}
	require.NoError(t, json.Unmarshal(raw, &decoded))
	return string(decoded.Meta)
}

// TestSignInMarker_RenderedOnListItemsOnly checks that every site that renders
// a tool list puts the marker under _meta for the sign-in tool and nothing on
// a plain tool.
func TestSignInMarker_RenderedOnListItemsOnly(t *testing.T) {
	t.Parallel()
	tools := []vmcp.Tool{signInTool(), plainTool()}

	tests := []struct {
		name   string
		render func(t *testing.T) (withMarker, without []byte)
	}{
		{"modern tools/list", func(t *testing.T) ([]byte, []byte) {
			t.Helper()
			result, err := newModernToolsList(tools, testServerName, testServerVersion, "")
			require.NoError(t, err)
			require.Len(t, result.Tools, 2)
			return mustMarshal(t, result.Tools[0]), mustMarshal(t, result.Tools[1])
		}},
		{"call-binding list items", func(t *testing.T) ([]byte, []byte) {
			t.Helper()
			s := &Server{core: &fakeCore{tools: tools}}
			items, err := s.callBindingListItems(context.Background(), nil, "tools/list", "s")
			require.NoError(t, err)
			require.Len(t, items, 2)
			return items[0], items[1]
		}},
		{"core session tools", func(t *testing.T) ([]byte, []byte) {
			t.Helper()
			s := &Server{core: &fakeCore{tools: tools}, backendRegistry: vmcp.NewImmutableRegistry(nil)}
			got, _, err := s.coreSessionTools(context.Background(), "sid", nil)
			require.NoError(t, err)
			require.Len(t, got, 2)
			return mustMarshal(t, got[0].Tool), mustMarshal(t, got[1].Tool)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			with, without := tt.render(t)
			assert.JSONEq(t, wantSignInMeta, metaOf(t, with))
			assert.NotContains(t, string(without), "_meta")
		})
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}
