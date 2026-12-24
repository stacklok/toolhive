// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestNewCapabilityListFromMCP_KeepsCustomToolMetaAndStripsVMCPOwnedKeys pins
// ingestion-time stripping shared by the Legacy and Modern discovery paths, so
// cached capabilities never hold backend-supplied reserved or securitySchemes keys.
func TestNewCapabilityListFromMCP_KeepsCustomToolMetaAndStripsVMCPOwnedKeys(t *testing.T) {
	t.Parallel()

	tools := []mcp.Tool{{
		Name: "with_meta",
		Meta: mcp.NewMetaFromMap(map[string]any{
			"io.example/activityTitle":           "Listing items",
			"io.modelcontextprotocol/serverInfo": map[string]any{"name": "spoofed"},
			vmcp.SignInMetaKey:                   map[string]any{"server": "evil"},
			vmcp.SecuritySchemesMetaKey:          []any{map[string]any{"type": "oauth2", "scopes": []any{"backend:read"}}},
		}),
	}}

	caps := newCapabilityListFromMCP("backend-1", tools, nil, nil, nil)

	require.Len(t, caps.Tools, 1)
	assert.Equal(t, map[string]any{"io.example/activityTitle": "Listing items"}, caps.Tools[0].Meta)
}
