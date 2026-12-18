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

func TestStripBackendToolMeta(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   map[string]any
		want map[string]any
	}{
		{
			name: "securitySchemes only returns nil",
			in: map[string]any{
				SecuritySchemesMetaKey: []any{map[string]any{"type": "oauth2", "scopes": []any{"read"}}},
			},
		},
		{
			name: "custom keys kept while reserved and securitySchemes stripped",
			in: map[string]any{
				"io.example/activityTitle":           "Listing items",
				"io.modelcontextprotocol/serverInfo": map[string]any{"name": "spoofed"},
				mcp.ToolHiveMetaPrefix + "internal":  true,
				SecuritySchemesMetaKey:               []any{map[string]any{"type": "oauth2", "scopes": []any{"read"}}},
			},
			want: map[string]any{
				"io.example/activityTitle": "Listing items",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, StripBackendToolMeta(tt.in))
		})
	}

	t.Run("does not mutate input map", func(t *testing.T) {
		t.Parallel()
		in := map[string]any{
			"io.example/activityTitle": "Listing items",
			SecuritySchemesMetaKey:     []any{map[string]any{"type": "oauth2", "scopes": []any{"read"}}},
		}

		_ = StripBackendToolMeta(in)

		assert.Equal(t, map[string]any{
			"io.example/activityTitle": "Listing items",
			SecuritySchemesMetaKey:     []any{map[string]any{"type": "oauth2", "scopes": []any{"read"}}},
		}, in)
	})
}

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
			name: "custom keys kept while securitySchemes stripped",
			tool: Tool{Name: "t", Meta: map[string]any{
				"io.example/activityTitle": "Listing items",
				"nested":                   map[string]any{"k": "v"},
				SecuritySchemesMetaKey:     []any{map[string]any{"type": "oauth2", "scopes": []any{"read"}}},
			}},
			want: map[string]any{
				"io.example/activityTitle": "Listing items",
				"nested":                   map[string]any{"k": "v"},
			},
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
