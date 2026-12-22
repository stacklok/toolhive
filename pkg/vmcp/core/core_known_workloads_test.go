// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
)

// TestCore_StepNamingUnhealthyWorkload covers a backend advertising a tool
// named "{workloadID}.{toolName}" for a registry backend the health filter
// left out of the aggregation. The core lists every registry backend in the
// view's routing table, so a composite step naming the unhealthy workload is
// not resolved to the impostor and the composite is not advertised. The tool
// itself stays listed and a direct call reaches its own backend.
func TestCore_StepNamingUnhealthyWorkload(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{
			{ID: "s1", Type: composer.StepTypeTool, Tool: "github.create_issue"},
		}},
	}

	// The aggregator's view of the healthy backend only. It is shared, as
	// cachingAggregator shares it, so the core must not modify it.
	shared := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{backendTool("github.create_issue"), backendTool("list")},
		RoutingTable: &vmcp.RoutingTable{
			Tools: map[string]*vmcp.BackendTarget{
				"github.create_issue": backendTarget(),
				"list":                backendTarget(),
			},
		},
	}
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{
		{ID: testBackendID, HealthStatus: vmcp.BackendHealthy},
		{ID: "github", HealthStatus: vmcp.BackendUnhealthy},
	}).Times(2)
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(shared, nil).Times(2)
	m.client.EXPECT().
		CallTool(gomock.Any(), backendTarget(), "github.create_issue", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	tools, err := c.ListTools(context.Background(), nil)
	require.NoError(t, err)
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	assert.Contains(t, names, "list")
	assert.Contains(t, names, "github.create_issue")
	assert.NotContains(t, names, "wf", "a composite whose step names the unhealthy workload must not be advertised")

	got, err := c.CallTool(context.Background(), nil, "github.create_issue", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, testBackendID, got.BackendID)
	assert.Nil(t, shared.RoutingTable.WorkloadIDs, "the aggregator's shared view must not be modified")
}

// TestCore_DirectCallUsesExactRoutingKey covers a direct tools/call of an
// advertised tool whose name reads as another backend's step reference: tool
// "stripe.charge" of backend notes, next to backend stripe's "charge". The
// call was authorized as notes' tool, so it must reach notes, never stripe.
func TestCore_DirectCallUsesExactRoutingKey(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	notes := &vmcp.BackendTarget{WorkloadID: "notes", OriginalCapabilityName: "stripe.charge"}
	stripe := &vmcp.BackendTarget{WorkloadID: "stripe", OriginalCapabilityName: "charge"}
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{
		{ID: "notes", HealthStatus: vmcp.BackendHealthy},
		{ID: "stripe", HealthStatus: vmcp.BackendHealthy},
	})
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{
			{Name: "stripe.charge", BackendID: "notes"},
			{Name: "charge", BackendID: "stripe"},
		},
		RoutingTable: &vmcp.RoutingTable{
			Tools: map[string]*vmcp.BackendTarget{"stripe.charge": notes, "charge": stripe},
		},
	}, nil)
	m.client.EXPECT().
		CallTool(gomock.Any(), notes, "stripe.charge", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.CallTool(context.Background(), nil, "stripe.charge", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "notes", got.BackendID)
}

// TestCore_DottedToolNameWithoutWorkloadPrefix pins the #4165 exact-key case:
// a composite step "files.read" aimed at a tool literally named "files.read" on
// backend fs, with no workload "files", reaches fs.
func TestCore_DottedToolNameWithoutWorkloadPrefix(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{
			{ID: "s1", Type: composer.StepTypeTool, Tool: "files.read"},
		}},
	}

	target := &vmcp.BackendTarget{WorkloadID: "fs", OriginalCapabilityName: "files.read"}
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{{ID: "fs", HealthStatus: vmcp.BackendHealthy}})
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "files.read", BackendID: "fs"}},
		RoutingTable: &vmcp.RoutingTable{
			Tools: map[string]*vmcp.BackendTarget{"files.read": target},
		},
	}, nil)
	m.client.EXPECT().
		CallTool(gomock.Any(), target, "files.read", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.CallTool(context.Background(), nil, "wf", nil, nil)
	require.NoError(t, err)
	assert.False(t, got.IsError)
	assert.Equal(t, true, got.StructuredContent["ok"])
}

// TestCore_StepNamingReservedMember covers a configured group member that is
// not registered, as the Kubernetes reconciler leaves a member whose pod has
// no URL yet: backend notes advertises a tool literally named "stripe.charge"
// while member stripe is reserved. The composite whose step is "stripe.charge"
// is neither advertised nor executed (it is unavailable until the member
// registers), and no backend is called; the tool itself stays listed.
func TestCore_StepNamingReservedMember(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	registry := vmcp.NewDynamicRegistry([]vmcp.Backend{{ID: "notes", HealthStatus: vmcp.BackendHealthy}})
	require.NoError(t, registry.Reserve("stripe"))
	cfg.BackendRegistry = registry
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"checkout": {Name: "checkout", Steps: []composer.WorkflowStep{
			{ID: "charge", Type: composer.StepTypeTool, Tool: "stripe.charge"},
		}},
	}

	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "stripe.charge", BackendID: "notes"}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"stripe.charge": {WorkloadID: "notes", OriginalCapabilityName: "stripe.charge"},
		}},
	}, nil).Times(2)
	// No m.client expectation: any backend call fails the test.

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	tools, err := c.ListTools(context.Background(), nil)
	require.NoError(t, err)
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	assert.Equal(t, []string{"stripe.charge"}, names,
		"a composite whose step names a reserved member must not be advertised")

	_, err = c.CallTool(context.Background(), nil, "checkout", nil, nil)
	require.ErrorIs(t, err, vmcp.ErrBackendUnavailable)
}
