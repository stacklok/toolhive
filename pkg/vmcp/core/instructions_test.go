// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
)

// TestDiscover_BackendInstructions verifies that Discover returns the
// instructions of each backend the identity is admitted to a capability of,
// whatever its kind, and of no other backend: not of one whose capabilities the
// policies deny, or whose only tool a composite tool of the same name hides.
func TestDiscover_BackendInstructions(t *testing.T) {
	t.Parallel()

	_, m := baseConfig(t)
	c := checkCore(m, cedarAdmissionWith(t,
		`permit(principal, action == Action::"call_tool", resource == Tool::"open");`,
		`permit(principal, action == Action::"call_tool", resource == Tool::"composite");`,
		`permit(principal, action == Action::"read_resource", resource == Resource::"file:///open");`,
		`permit(principal, action == Action::"read_resource", resource == Resource::"file:///open/{name}");`,
		`permit(principal, action == Action::"get_prompt", resource == Prompt::"open");`,
	))
	c.workflowDefs = map[string]*composer.WorkflowDefinition{
		"composite": {Name: "composite", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "open"}}},
	}
	expectAggregationAnyTimes(m, &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{
			toolOn("open", "tool-backend"), toolOn("closed", "tool-backend"),
			toolOn("denied", "denied-tool"), toolOn("composite", "shadowed-tool"),
		},
		Resources: []vmcp.Resource{
			{URI: "file:///open", BackendID: "resource-backend"}, {URI: "file:///denied", BackendID: "denied-resource"},
		},
		ResourceTemplates: []vmcp.ResourceTemplate{
			{URITemplate: "file:///open/{name}", BackendID: "template-backend"},
			{URITemplate: "file:///denied/{name}", BackendID: "denied-template"},
		},
		Prompts: []vmcp.Prompt{{Name: "open", BackendID: "prompt-backend"}, {Name: "denied", BackendID: "denied-prompt"}},
		BackendInstructions: map[string]string{
			"tool-backend":     "tool",
			"resource-backend": "resource",
			"template-backend": "template",
			"prompt-backend":   "prompt",
			"denied-tool":      "secret",
			"shadowed-tool":    "secret",
			"denied-resource":  "secret",
			"denied-template":  "secret",
			"denied-prompt":    "secret",
			"no-capability":    "secret",
		},
		RoutingTable: &vmcp.RoutingTable{},
	})

	capabilities, err := c.Discover(t.Context(), cedarIdentity())
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"tool-backend":     "tool",
		"resource-backend": "resource",
		"template-backend": "template",
		"prompt-backend":   "prompt",
	}, capabilities.BackendInstructions)
}

// TestDiscover_BackendInstructions_LeavesTheViewIntact verifies that filtering
// the instructions for one identity does not take them from the next one: the
// caching aggregator hands both the same view.
func TestDiscover_BackendInstructions_LeavesTheViewIntact(t *testing.T) {
	t.Parallel()

	_, m := baseConfig(t)
	expectAggregationAnyTimes(m, &aggregator.AggregatedCapabilities{
		Tools:               []vmcp.Tool{backendTool("echo")},
		BackendInstructions: map[string]string{testBackendID: "Call echo once."},
		RoutingTable:        &vmcp.RoutingTable{},
	})
	denied := checkCore(m, newCedarAdmission(&mockAuthorizer{results: map[string]mockResult{"echo": {authorized: false}}}))
	admitted := checkCore(m, newCedarAdmission(&mockAuthorizer{results: map[string]mockResult{"echo": {authorized: true}}}))

	capabilities, err := denied.Discover(t.Context(), cedarIdentity())
	require.NoError(t, err)
	assert.Empty(t, capabilities.BackendInstructions)

	capabilities, err = admitted.Discover(t.Context(), cedarIdentity())
	require.NoError(t, err)
	assert.Equal(t, map[string]string{testBackendID: "Call echo once."}, capabilities.BackendInstructions)
}
