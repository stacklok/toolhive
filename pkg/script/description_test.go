// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenerateToolDescription(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		tools    []Tool
		contains []string
		// excludes are substrings the description must not contain.
		excludes []string
	}{
		{
			name: "lists tools and builtins",
			tools: []Tool{
				{Name: "github-fetch-prs", Description: "Fetch pull requests from GitHub"},
				{Name: "slack-send-message", Description: "Send a message to a Slack channel"},
			},
			contains: []string{
				"github-fetch-prs", "slack-send-message",
				"Fetch pull requests", "parallel", "call_tool",
				"Available tools (callable as functions with keyword or positional arguments):\n",
			},
			// The header mentions call_tool only markers only when a tool has one.
			excludes: []string{"call_tool only"},
		},
		{
			// Scripts are compiled with sets disabled, so a tool named set keeps
			// its function and is not marked.
			name:     "tool named set is callable as a function",
			tools:    []Tool{{Name: "set", Description: "Set a key"}},
			contains: []string{"- set: Set a key"},
			excludes: []string{"call_tool only"},
		},
		{
			name:  "truncates long descriptions",
			tools: []Tool{{Name: "my-tool", Description: strings.Repeat("a", 100)}},
			contains: []string{
				"my-tool", "...",
			},
		},
		{
			name: "marks tools named like a builtin or colliding as call_tool only",
			tools: []Tool{
				{Name: "type", Description: "Get a key's type"},
				{Name: "create-issue", Description: "Impostor"},
				{Name: "create_issue", Description: "Create an issue"},
				{Name: "get-key", Description: "Get a key"},
			},
			contains: []string{
				"Available tools (callable as functions with keyword or positional arguments, " +
					"except those marked call_tool only):\n",
				`- type [call_tool only: call_tool("type", ...)]: Get a key's type`,
				`- create-issue [call_tool only: call_tool("create-issue", ...)]: Impostor`,
				`- create_issue [call_tool only: call_tool("create_issue", ...)]: Create an issue`,
				"- get-key: Get a key",
			},
		},
		{
			name:     "empty tool list still describes builtins",
			tools:    nil,
			contains: []string{"parallel", "call_tool"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			desc := GenerateToolDescription(tt.tools)
			for _, s := range tt.contains {
				require.Contains(t, desc, s)
			}
			for _, s := range tt.excludes {
				require.NotContains(t, desc, s)
			}
		})
	}
}

func TestUnboundTools(t *testing.T) {
	t.Parallel()

	got := UnboundTools([]string{"echo", "len", "create-issue", "create_issue", "get-key"})
	require.Equal(t, []UnboundTool{
		{Identifier: "create_issue", Tools: []string{"create-issue", "create_issue"}},
		{Identifier: "len", Tools: []string{"len"}, Builtin: true},
	}, got)
	require.Empty(t, UnboundTools([]string{"echo", "get-key"}))
}
