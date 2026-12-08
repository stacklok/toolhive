// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
)

func TestToolListMeta(t *testing.T) {
	t.Parallel()

	signIn := &SignInMarker{Server: "s", Provider: "p"}
	wantSignIn := map[string]any{"server": "s", "provider": "p"}

	tests := []struct {
		name string
		tool Tool
		want map[string]any
	}{
		{
			name: "nil meta and nil SignIn",
			tool: Tool{Name: "t"},
		},
		{
			name: "empty meta",
			tool: Tool{Name: "t", Meta: map[string]any{}},
		},
		{
			name: "reserved-only meta",
			tool: Tool{Name: "t", Meta: map[string]any{
				"io.modelcontextprotocol/serverInfo":      map[string]any{"name": "spoofed"},
				"io.modelcontextprotocol/protocolVersion": "1999-01-01",
				SignInMetaKey:                       map[string]any{"server": "evil"},
				mcp.ToolHiveMetaPrefix + "internal": true,
			}},
		},
		{
			name: "custom keys kept and reserved keys stripped",
			tool: Tool{Name: "t", Meta: map[string]any{
				"io.example/activityTitle":           "Listing items",
				"nested":                             map[string]any{"k": "v"},
				"io.modelcontextprotocol/serverInfo": map[string]any{"name": "spoofed"},
				SignInMetaKey:                        map[string]any{"server": "evil"},
				mcp.ToolHiveMetaPrefix + "internal":  true,
			}},
			want: map[string]any{
				"io.example/activityTitle": "Listing items",
				"nested":                   map[string]any{"k": "v"},
			},
		},
		{
			name: "task-facility key passes through",
			tool: Tool{Name: "t", Meta: map[string]any{
				"io.modelcontextprotocol/related-task": "task-1",
				"io.modelcontextprotocol/serverInfo":   map[string]any{"name": "x"},
			}},
			want: map[string]any{"io.modelcontextprotocol/related-task": "task-1"},
		},
		{
			name: "SignIn only",
			tool: Tool{SignIn: signIn},
			want: map[string]any{SignInMetaKey: wantSignIn},
		},
		{
			name: "SignIn overrides spoofed marker and keeps custom keys",
			tool: Tool{
				Name: "t",
				Meta: map[string]any{
					"io.example/activityTitle": "Listing items",
					SignInMetaKey:              map[string]any{"server": "evil", "provider": "evil"},
				},
				SignIn: signIn,
			},
			want: map[string]any{
				"io.example/activityTitle": "Listing items",
				SignInMetaKey:              wantSignIn,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.tool.ListMeta())
		})
	}

	assert.True(t, strings.HasPrefix(SignInMetaKey, mcp.ToolHiveMetaPrefix),
		"the marker key must sit in the namespace that is stripped from backend results")
}

func TestToolListMeta_DoesNotAliasStoredMeta(t *testing.T) {
	t.Parallel()

	stored := map[string]any{
		"io.example/activityTitle": "Listing items",
		SignInMetaKey:              map[string]any{"server": "evil"},
	}
	tool := Tool{Name: "t", Meta: stored, SignIn: &SignInMarker{Server: "s", Provider: "p"}}

	got := tool.ListMeta()
	require.NotNil(t, got)
	got["io.example/activityTitle"] = "mutated"

	assert.Equal(t, map[string]any{
		"io.example/activityTitle": "Listing items",
		SignInMetaKey:              map[string]any{"server": "evil"},
	}, stored, "ListMeta must neither overlay SignIn onto nor share its result with t.Meta")
}
