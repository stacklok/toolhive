// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestInitAndQueryCapabilities_ListExclusions verifies that persistent Legacy
// session initialization never requests a list kind the backend excludes,
// while still listing and returning every kind it does not exclude.
func TestInitAndQueryCapabilities_ListExclusions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		exclusions vmcp.ListExclusions
	}{
		{name: "none", exclusions: vmcp.ListExclusions{}},
		{name: "tools", exclusions: vmcp.ListExclusions{Tools: true}},
		{name: "prompts", exclusions: vmcp.ListExclusions{Prompts: true}},
		{name: "resources", exclusions: vmcp.ListExclusions{Resources: true}},
		{
			name:       "all but tools",
			exclusions: vmcp.ListExclusions{Prompts: true, Resources: true, ResourceTemplates: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fb := &fakeBackend{
				advertiseTools:     true,
				advertiseResources: true,
				advertisePrompts:   true,
				tools:              []mcp.Tool{{Name: "echo"}},
				resources:          []mcp.Resource{{URI: "file:///readme.txt", Name: "readme"}},
				prompts:            []mcp.Prompt{{Name: "review"}},
			}
			url := newFakeBackend(t, fb)
			c := newTestClient(t, url)
			target := &vmcp.BackendTarget{
				WorkloadID:     "fake-backend",
				WorkloadName:   "fake-backend",
				BaseURL:        url,
				TransportType:  "streamable-http",
				ListExclusions: tt.exclusions,
			}

			caps, err := initAndQueryCapabilities(t.Context(), c, target)
			require.NoError(t, err)

			wantCalls := func(excluded bool) int {
				if excluded {
					return 0
				}
				return 1
			}
			assert.Equal(t, wantCalls(tt.exclusions.Tools), fb.callCount(string(mcp.MethodToolsList)), "tools/list")
			assert.Equal(t, wantCalls(tt.exclusions.Prompts), fb.callCount(string(mcp.MethodPromptsList)), "prompts/list")
			assert.Equal(t, wantCalls(tt.exclusions.Resources), fb.callCount(string(mcp.MethodResourcesList)), "resources/list")

			assert.Equal(t, tt.exclusions.Tools, len(caps.Tools) == 0, "tools")
			assert.Equal(t, tt.exclusions.Prompts, len(caps.Prompts) == 0, "prompts")
			assert.Equal(t, tt.exclusions.Resources, len(caps.Resources) == 0, "resources")
		})
	}
}
