// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cedar

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authz/authorizers"
)

// TestAuthorizeEventSubscribe pins the Cedar mapping of an MCP Events request:
// Action::"subscribe_event" on Event::"<name>", with the subscription
// arguments in the context and on the resource under the "arg_" prefix tool
// arguments use, and name, operation and feature on the resource entity.
func TestAuthorizeEventSubscribe(t *testing.T) {
	t.Parallel()

	const clockTickOnly = `permit(principal, action == Action::"subscribe_event", resource == Event::"clock-tick");`
	const utcOnly = `permit(principal, action == Action::"subscribe_event", resource == Event::"clock-tick")
		when { context has arg_zone && context.arg_zone == "UTC" };`

	tests := []struct {
		name      string
		policies  []string
		eventName string
		args      map[string]interface{}
		want      bool
	}{
		{
			name:      "policy naming the event permits it",
			policies:  []string{clockTickOnly},
			eventName: "clock-tick",
			want:      true,
		},
		{
			name:      "policy naming another event denies it",
			policies:  []string{clockTickOnly},
			eventName: "custom-event",
			want:      false,
		},
		{
			name:      "policy set naming no event denies",
			policies:  []string{`permit(principal, action == Action::"call_tool", resource);`},
			eventName: "clock-tick",
			want:      false,
		},
		{
			name:      "call_tool permit on a same-named tool does not permit the event",
			policies:  []string{`permit(principal, action == Action::"call_tool", resource == Tool::"clock-tick");`},
			eventName: "clock-tick",
			want:      false,
		},
		{
			name:      "forbid on the event overrides a broad permit",
			policies:  []string{`permit(principal, action, resource);`, `forbid(principal, action, resource == Event::"clock-tick");`},
			eventName: "clock-tick",
			want:      false,
		},
		{
			name:      "context argument policy permits the matching value",
			policies:  []string{utcOnly},
			eventName: "clock-tick",
			args:      map[string]interface{}{"zone": "UTC"},
			want:      true,
		},
		{
			name:      "context argument policy denies another value",
			policies:  []string{utcOnly},
			eventName: "clock-tick",
			args:      map[string]interface{}{"zone": "PST"},
			want:      false,
		},
		{
			name:      "context argument policy denies absent arguments",
			policies:  []string{utcOnly},
			eventName: "clock-tick",
			want:      false,
		},
		{
			name: "resource carries the arguments too",
			policies: []string{`permit(principal, action == Action::"subscribe_event", resource)
				when { resource has arg_zone && resource.arg_zone == "UTC" };`},
			eventName: "clock-tick",
			args:      map[string]interface{}{"zone": "UTC"},
			want:      true,
		},
		{
			name: "resource exposes name, operation and feature",
			policies: []string{`permit(principal, action == Action::"subscribe_event", resource)
				when { resource.name == "clock-tick" && resource.operation == "subscribe" && resource.feature == "event" };`},
			eventName: "clock-tick",
			want:      true,
		},
		{
			name: "standard resource attributes take precedence over a same-named argument",
			policies: []string{`permit(principal, action == Action::"subscribe_event", resource)
				when { resource.name == "clock-tick" };`},
			eventName: "custom-event",
			args:      map[string]interface{}{"name": "clock-tick"},
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := authorizeWithClaims(t, tt.policies, nil,
				authorizers.MCPFeatureEvent, authorizers.MCPOperationSubscribe, tt.eventName, tt.args)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestAuthorizeOperationDispatch pins which Cedar action and entity each
// feature/operation pair is decided on. Each policy permits only the expected
// action on the expected entity, so a pair dispatched anywhere else is denied.
func TestAuthorizeOperationDispatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		policy     string
		feature    authorizers.MCPFeature
		operation  authorizers.MCPOperation
		resourceID string
	}{
		{
			name:       "tool call",
			policy:     `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
			feature:    authorizers.MCPFeatureTool,
			operation:  authorizers.MCPOperationCall,
			resourceID: "weather",
		},
		{
			name:       "tool read",
			policy:     `permit(principal, action == Action::"read_tool", resource == Tool::"weather");`,
			feature:    authorizers.MCPFeatureTool,
			operation:  authorizers.MCPOperationRead,
			resourceID: "weather",
		},
		{
			name:       "prompt get",
			policy:     `permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`,
			feature:    authorizers.MCPFeaturePrompt,
			operation:  authorizers.MCPOperationGet,
			resourceID: "greeting",
		},
		{
			name:       "resource read",
			policy:     `permit(principal, action == Action::"read_resource", resource == Resource::"data");`,
			feature:    authorizers.MCPFeatureResource,
			operation:  authorizers.MCPOperationRead,
			resourceID: "data",
		},
		{
			name:       "skill get",
			policy:     `permit(principal, action == Action::"get_skill", resource == Skill::"mcp://example/skill");`,
			feature:    authorizers.MCPFeatureSkill,
			operation:  authorizers.MCPOperationGet,
			resourceID: "mcp://example/skill",
		},
		{
			name:       "event subscribe",
			policy:     `permit(principal, action == Action::"subscribe_event", resource == Event::"clock-tick");`,
			feature:    authorizers.MCPFeatureEvent,
			operation:  authorizers.MCPOperationSubscribe,
			resourceID: "clock-tick",
		},
		{
			name:      "tool list",
			policy:    `permit(principal, action == Action::"list_tools", resource == FeatureType::"tool");`,
			feature:   authorizers.MCPFeatureTool,
			operation: authorizers.MCPOperationList,
		},
		{
			name:      "event list",
			policy:    `permit(principal, action == Action::"list_events", resource == FeatureType::"event");`,
			feature:   authorizers.MCPFeatureEvent,
			operation: authorizers.MCPOperationList,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := authorizeWithClaims(t, []string{tt.policy}, nil, tt.feature, tt.operation, tt.resourceID, nil)
			require.NoError(t, err)
			assert.True(t, got, "the pair must be decided on the action and entity the policy names")
		})
	}
}

// TestAuthorizeOperationUnsupportedPairs pins that the event feature is
// decided only through subscribe (and list), and subscribe only for events:
// any other pairing is an error, not a decision a broad permit could allow.
func TestAuthorizeOperationUnsupportedPairs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		feature   authorizers.MCPFeature
		operation authorizers.MCPOperation
	}{
		{name: "event call", feature: authorizers.MCPFeatureEvent, operation: authorizers.MCPOperationCall},
		{name: "event read", feature: authorizers.MCPFeatureEvent, operation: authorizers.MCPOperationRead},
		{name: "event get", feature: authorizers.MCPFeatureEvent, operation: authorizers.MCPOperationGet},
		{name: "tool subscribe", feature: authorizers.MCPFeatureTool, operation: authorizers.MCPOperationSubscribe},
		{name: "resource subscribe", feature: authorizers.MCPFeatureResource, operation: authorizers.MCPOperationSubscribe},
		{name: "prompt subscribe", feature: authorizers.MCPFeaturePrompt, operation: authorizers.MCPOperationSubscribe},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := authorizeWithClaims(t, []string{`permit(principal, action, resource);`}, nil,
				tt.feature, tt.operation, "clock-tick", nil)
			require.Error(t, err)
			assert.False(t, got)
		})
	}
}
