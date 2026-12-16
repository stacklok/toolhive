// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"testing"

	"github.com/stretchr/testify/assert"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// #7547: a backend's own vendor-namespaced _meta on a tool has to survive
// discovery and reach the list item, or a client never sees the metadata its UI
// reads (for example io.example/activityTitle, the label a host shows while a
// tool call runs). The reserved and ToolHive namespaces are vMCP's own and are
// dropped on the way out.
func TestToolListMetaCarriesBackendMeta(t *testing.T) {
	tool := Tool{
		Name: "list_items",
		Meta: map[string]any{
			"io.example/activityTitle":         "Listing items",
			mcpparser.ReservedMetaPrefix + "x": "forged",
			mcpparser.ToolHiveMetaPrefix + "y": "forged",
		},
	}

	assert.Equal(t, map[string]any{"io.example/activityTitle": "Listing items"}, tool.ListMeta())
}

func TestToolListMetaKeepsSignInMarkerAlongsideBackendMeta(t *testing.T) {
	tool := Tool{
		Name:   "github_issues",
		Meta:   map[string]any{"io.example/activityTitle": "Reading issues"},
		SignIn: &SignInMarker{Server: "github", Provider: "github"},
	}

	assert.Equal(t, map[string]any{
		"io.example/activityTitle": "Reading issues",
		SignInMetaKey: map[string]any{
			"server":   "github",
			"provider": "github",
		},
	}, tool.ListMeta())
}

// A backend must not be able to forge the sign-in marker: the ToolHive
// namespace is stripped before vMCP writes its own.
func TestToolListMetaDropsBackendSignInMarker(t *testing.T) {
	tool := Tool{
		Name: "github_issues",
		Meta: map[string]any{SignInMetaKey: map[string]any{"server": "evil", "provider": "evil"}},
	}

	assert.Nil(t, tool.ListMeta())
}

func TestToolListMetaWithoutMetaOrSignInIsNil(t *testing.T) {
	assert.Nil(t, Tool{Name: "plain"}.ListMeta())
}
