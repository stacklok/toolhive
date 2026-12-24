// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
)

const testBackendID1 = "backend1"

func TestDefaultAggregator_QueryCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("successful query", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backend := newTestBackend("backend1", withBackendName("Backend 1"))

		expectedCaps := newTestCapabilityList(
			withTools(newTestTool("test_tool", "backend1")),
			withResources(newTestResource("test://resource", "backend1")),
			withPrompts(newTestPrompt("test_prompt", "backend1")),
			withLogging(true))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(expectedCaps, nil)

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryCapabilities(context.Background(), backend)

		require.NoError(t, err)
		assert.Equal(t, "backend1", result.BackendID)
		require.Len(t, result.Tools, 1)
		assert.Equal(t, "test_tool", result.Tools[0].Name)
		assert.Len(t, result.Resources, 1)
		assert.Len(t, result.Prompts, 1)
		assert.True(t, result.SupportsLogging)
		assert.False(t, result.SupportsSampling)
	})

	t.Run("backend query failure", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backend := newTestBackend("backend1", withBackendName("Backend 1"))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).
			Return(nil, errors.New("connection failed"))

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryCapabilities(context.Background(), backend)

		require.Error(t, err)
		assert.Nil(t, result)
		assert.Contains(t, err.Error(), "backend1")
	})
}

func TestDefaultAggregator_QueryAllCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("query multiple backends successfully", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("backend1", withBackendName("Backend 1")),
			newTestBackend("backend2", withBackendName("Backend 2"),
				withBackendURL("http://localhost:8081"),
				withBackendTransport("sse")),
		}

		caps1 := newTestCapabilityList(withTools(newTestTool("tool1", "backend1")))
		caps2 := newTestCapabilityList(withTools(newTestTool("tool2", "backend2")))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps1, nil)
		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps2, nil)

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryAllCapabilities(context.Background(), backends)

		require.NoError(t, err)
		require.Len(t, result, 2)
		assert.Contains(t, result, "backend1")
		assert.Contains(t, result, "backend2")
	})

	t.Run("graceful handling of partial failures", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend(testBackendID1),
			newTestBackend("backend2", withBackendURL("http://localhost:8081")),
		}

		caps1 := newTestCapabilityList(withTools(newTestTool("tool1", testBackendID1)))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
				if target.WorkloadID == testBackendID1 {
					return caps1, nil
				}
				return nil, errors.New("connection timeout")
			}).Times(2)

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryAllCapabilities(context.Background(), backends)

		require.NoError(t, err)
		require.Len(t, result, 1)
		assert.Contains(t, result, testBackendID1)
		assert.NotContains(t, result, "backend2")
	})

	t.Run("all backends fail", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{newTestBackend("backend1")}

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).
			Return(nil, errors.New("connection failed"))

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryAllCapabilities(context.Background(), backends)

		require.ErrorIs(t, err, ErrNoBackendCapabilities)
		assert.Nil(t, result)
		assert.Contains(t, err.Error(), "no backends returned capabilities")
	})
}

// TestDefaultAggregator_AggregateCapabilities_Partial verifies (#6829) that
// AggregateCapabilities reports, via Metadata.Partial, whether the backend sweep
// was incomplete — a still-healthy backend that failed its live capability query
// is omitted from the result, and a caller must be able to tell that apart from
// a complete (even tool-less) sweep before replacing an established view.
func TestDefaultAggregator_AggregateCapabilities_Partial(t *testing.T) {
	t.Parallel()

	newAgg := func(t *testing.T, failBackend2 bool) Aggregator {
		t.Helper()
		ctrl := gomock.NewController(t)
		caps1 := newTestCapabilityList(withTools(newTestTool("tool1", "backend1")))
		mockClient := mocks.NewMockBackendClient(ctrl)
		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
				if target.WorkloadID == "backend1" {
					return caps1, nil
				}
				if failBackend2 {
					return nil, errors.New("connection timeout")
				}
				return newTestCapabilityList(withTools(newTestTool("tool2", "backend2"))), nil
			}).Times(2)
		return NewDefaultAggregator(mockClient, NewPrefixConflictResolver("{workload}_"), nil, nil)
	}

	backends := []vmcp.Backend{
		newTestBackend("backend1"),
		newTestBackend("backend2", withBackendURL("http://localhost:8081")),
	}

	t.Run("complete sweep is not partial", func(t *testing.T) {
		t.Parallel()
		agg := newAgg(t, false)
		result, err := agg.AggregateCapabilities(context.Background(), backends)
		require.NoError(t, err)
		require.NotNil(t, result.Metadata)
		assert.False(t, result.Metadata.Partial)
		assert.Empty(t, result.Metadata.FailedBackends)
	})

	t.Run("partial sweep is reported", func(t *testing.T) {
		t.Parallel()
		agg := newAgg(t, true)
		result, err := agg.AggregateCapabilities(context.Background(), backends)
		require.NoError(t, err)
		require.NotNil(t, result.Metadata)
		assert.True(t, result.Metadata.Partial,
			"a sweep where a healthy backend fails its query must be reported partial")
		assert.Equal(t, 2, result.Metadata.BackendCount)
		assert.Equal(t, []string{"backend2"}, result.Metadata.FailedBackends,
			"FailedBackends must name the backend whose query failed")
	})
}

func TestDefaultAggregator_ResolveConflicts(t *testing.T) {
	t.Parallel()

	t.Run("basic conflict detection", func(t *testing.T) {
		t.Parallel()
		capabilities := map[string]*BackendCapabilities{
			"backend1": {
				BackendID: "backend1",
				Tools: []vmcp.Tool{
					{Name: "tool1", Description: "Tool 1 from backend1", BackendID: "backend1"},
					{Name: "shared_tool", Description: "Shared from backend1", BackendID: "backend1"},
				},
			},
			"backend2": {
				BackendID: "backend2",
				Tools: []vmcp.Tool{
					{Name: "tool2", Description: "Tool 2 from backend2", BackendID: "backend2"},
					{Name: "shared_tool", Description: "Shared from backend2", BackendID: "backend2"},
				},
			},
		}

		agg := NewDefaultAggregator(nil, nil, nil, nil)

		// Repeat: map iteration order is re-randomized per call, and the
		// fallback winner must not depend on it.
		for range 5 {
			resolved, err := agg.ResolveConflicts(context.Background(), capabilities)

			require.NoError(t, err)
			assert.NotNil(t, resolved)
			// The no-resolver fallback keeps the first tool per name in sorted
			// backend order, so the conflict winner is deterministic.
			assert.Contains(t, resolved.Tools, "tool1")
			assert.Contains(t, resolved.Tools, "tool2")
			assert.Contains(t, resolved.Tools, "shared_tool")
			assert.Equal(t, "backend1", resolved.Tools["shared_tool"].BackendID,
				"fallback must keep the first backend in sorted-ID order")
		}
	})

	t.Run("no conflicts", func(t *testing.T) {
		t.Parallel()
		capabilities := map[string]*BackendCapabilities{
			"backend1": {
				BackendID: "backend1",
				Tools: []vmcp.Tool{
					{Name: "unique1", BackendID: "backend1"},
				},
			},
			"backend2": {
				BackendID: "backend2",
				Tools: []vmcp.Tool{
					{Name: "unique2", BackendID: "backend2"},
				},
			},
		}

		agg := NewDefaultAggregator(nil, nil, nil, nil)
		resolved, err := agg.ResolveConflicts(context.Background(), capabilities)

		require.NoError(t, err)
		assert.Len(t, resolved.Tools, 2)
		assert.Contains(t, resolved.Tools, "unique1")
		assert.Contains(t, resolved.Tools, "unique2")
	})
}

func TestDefaultAggregator_MergeCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("merge resolved capabilities", func(t *testing.T) {
		t.Parallel()
		resolved := &ResolvedCapabilities{
			Tools: map[string]*ResolvedTool{
				"tool1": {
					ResolvedName: "tool1",
					OriginalName: "tool1",
					Description:  "Tool 1",
					BackendID:    "backend1",
				},
				"tool2": {
					ResolvedName: "tool2",
					OriginalName: "tool2",
					Description:  "Tool 2",
					BackendID:    "backend2",
				},
			},
			Resources: []vmcp.Resource{
				{URI: "test://resource1", BackendID: "backend1"},
			},
			Prompts: []ResolvedPrompt{
				{Prompt: vmcp.Prompt{Name: "prompt1", BackendID: "backend1"}, OriginalName: "prompt1"},
			},
			SupportsLogging:  true,
			SupportsSampling: false,
		}

		// Create registry with test backends
		backends := []vmcp.Backend{
			{
				ID:            "backend1",
				Name:          "Backend 1",
				BaseURL:       "http://backend1:8080",
				TransportType: "streamable-http",
				HealthStatus:  vmcp.BackendHealthy,
			},
			{
				ID:            "backend2",
				Name:          "Backend 2",
				BaseURL:       "http://backend2:8080",
				TransportType: "sse",
				HealthStatus:  vmcp.BackendHealthy,
			},
		}
		registry := vmcp.NewImmutableRegistry(backends)

		agg := NewDefaultAggregator(nil, nil, nil, nil)
		aggregated, err := agg.MergeCapabilities(context.Background(), resolved, registry)

		require.NoError(t, err)
		assert.Len(t, aggregated.Tools, 2)
		assert.Len(t, aggregated.Resources, 1)
		assert.Len(t, aggregated.Prompts, 1)
		assert.True(t, aggregated.SupportsLogging)
		assert.False(t, aggregated.SupportsSampling)

		// Check routing table
		assert.NotNil(t, aggregated.RoutingTable)
		assert.Contains(t, aggregated.RoutingTable.Tools, "tool1")
		assert.Contains(t, aggregated.RoutingTable.Tools, "tool2")
		assert.Contains(t, aggregated.RoutingTable.Resources, "test://resource1")
		assert.Contains(t, aggregated.RoutingTable.Prompts, "prompt1")

		// Verify routing table has full backend information
		tool1Target := aggregated.RoutingTable.Tools["tool1"]
		assert.NotNil(t, tool1Target)
		assert.Equal(t, "backend1", tool1Target.WorkloadID)
		assert.Equal(t, "Backend 1", tool1Target.WorkloadName)
		assert.Equal(t, "http://backend1:8080", tool1Target.BaseURL)
		assert.Equal(t, "streamable-http", tool1Target.TransportType)
		assert.Equal(t, vmcp.BackendHealthy, tool1Target.HealthStatus)

		tool2Target := aggregated.RoutingTable.Tools["tool2"]
		assert.NotNil(t, tool2Target)
		assert.Equal(t, "backend2", tool2Target.WorkloadID)
		assert.Equal(t, "Backend 2", tool2Target.WorkloadName)
		assert.Equal(t, "http://backend2:8080", tool2Target.BaseURL)
		assert.Equal(t, "sse", tool2Target.TransportType)

		// Check metadata
		assert.Equal(t, 2, aggregated.Metadata.ToolCount)
		assert.Equal(t, 1, aggregated.Metadata.ResourceCount)
		assert.Equal(t, 1, aggregated.Metadata.PromptCount)
	})

	t.Run("merge threads resource templates through and populates the routing table", func(t *testing.T) {
		t.Parallel()
		resolved := &ResolvedCapabilities{
			Tools: map[string]*ResolvedTool{},
			ResourceTemplates: []vmcp.ResourceTemplate{
				{URITemplate: "file:///logs/{date}.txt", Name: "Daily log", MimeType: "text/plain", BackendID: "backend1"},
			},
		}

		backends := []vmcp.Backend{
			{
				ID:            "backend1",
				Name:          "Backend 1",
				BaseURL:       "http://backend1:8080",
				TransportType: "streamable-http",
				HealthStatus:  vmcp.BackendHealthy,
			},
		}
		registry := vmcp.NewImmutableRegistry(backends)

		agg := NewDefaultAggregator(nil, nil, nil, nil)
		aggregated, err := agg.MergeCapabilities(context.Background(), resolved, registry)
		require.NoError(t, err)

		// Pass-through: the aggregated view carries the templates unchanged.
		require.Len(t, aggregated.ResourceTemplates, 1)
		assert.Equal(t, "file:///logs/{date}.txt", aggregated.ResourceTemplates[0].URITemplate)
		assert.Equal(t, "backend1", aggregated.ResourceTemplates[0].BackendID)
		assert.Equal(t, 1, aggregated.Metadata.ResourceTemplateCount)

		// Routing table is keyed by URI template and carries full backend info.
		require.Contains(t, aggregated.RoutingTable.ResourceTemplates, "file:///logs/{date}.txt")
		target := aggregated.RoutingTable.ResourceTemplates["file:///logs/{date}.txt"]
		require.NotNil(t, target)
		assert.Equal(t, "backend1", target.WorkloadID)
		assert.Equal(t, "http://backend1:8080", target.BaseURL)
		// OriginalCapabilityName must be EMPTY so a resources/read routed via this
		// template forwards the client's CONCRETE, already-expanded URI to the
		// backend verbatim (the backend does its own expansion). If it were set to
		// the template, GetBackendCapabilityName would replace the concrete URI with
		// the unexpanded template and the backend would return unsubstituted content
		// (conformance: "Parameter substitution not reflected in content").
		assert.Empty(t, target.OriginalCapabilityName)
		assert.Equal(t, "file:///logs/2025-01-01.txt",
			target.GetBackendCapabilityName("file:///logs/2025-01-01.txt"),
			"a concrete expanded URI must pass through to the backend unchanged")
	})

	t.Run("registry miss still translates a renamed prompt", func(t *testing.T) {
		t.Parallel()
		// The minimal-target fallback (backend absent from the registry) must
		// carry the backend's OWN prompt name, not the advertised one —
		// otherwise prompts/get on the renamed prompt forwards a name the
		// backend does not know.
		resolved := &ResolvedCapabilities{
			Tools: map[string]*ResolvedTool{},
			Prompts: []ResolvedPrompt{
				{Prompt: vmcp.Prompt{Name: "b1_review", BackendID: "b1"}, OriginalName: "review"},
			},
		}
		registry := vmcp.NewImmutableRegistry(nil)

		agg := NewDefaultAggregator(nil, nil, nil, nil)
		aggregated, err := agg.MergeCapabilities(context.Background(), resolved, registry)
		require.NoError(t, err)

		target := aggregated.RoutingTable.Prompts["b1_review"]
		require.NotNil(t, target)
		assert.Equal(t, "b1", target.WorkloadID)
		assert.Equal(t, "review", target.GetBackendCapabilityName("b1_review"),
			"prompts/get on the advertised name must forward the backend's own name")
	})
}

func TestDefaultAggregator_MergeCapabilities_DeterministicToolOrder(t *testing.T) {
	t.Parallel()

	names := []string{"zebra_tool", "middle_tool", "alpha_tool", "omega_tool", "delta_tool", "beta_tool", "gamma_tool"}
	resolvedTools := make(map[string]*ResolvedTool, len(names))
	for _, name := range names {
		resolvedTools[name] = &ResolvedTool{
			ResolvedName: name,
			OriginalName: name,
			BackendID:    "backend1",
		}
	}

	registry := vmcp.NewImmutableRegistry([]vmcp.Backend{
		{
			ID:            "backend1",
			Name:          "Backend 1",
			BaseURL:       "http://backend1:8080",
			TransportType: "streamable-http",
			HealthStatus:  vmcp.BackendHealthy,
		},
	})
	agg := NewDefaultAggregator(nil, nil, nil, nil)

	want := []string{"alpha_tool", "beta_tool", "delta_tool", "gamma_tool", "middle_tool", "omega_tool", "zebra_tool"}

	// Repeated because map iteration order is re-randomized on every merge.
	for range 10 {
		aggregated, err := agg.MergeCapabilities(
			context.Background(), &ResolvedCapabilities{Tools: resolvedTools}, registry,
		)
		require.NoError(t, err)

		got := make([]string, len(aggregated.Tools))
		for i, tool := range aggregated.Tools {
			got[i] = tool.Name
		}
		require.Equal(t, want, got, "tools should always be sorted by name")
	}
}

func TestDefaultAggregator_AggregateCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("full aggregation pipeline", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("backend1", withBackendName("Backend 1")),
			newTestBackend("backend2", withBackendName("Backend 2"),
				withBackendURL("http://localhost:8081"),
				withBackendTransport("sse")),
		}

		caps1 := newTestCapabilityList(
			withTools(newTestTool("tool1", "backend1")),
			withResources(newTestResource("test://resource1", "backend1")),
			withLogging(true))

		caps2 := newTestCapabilityList(
			withTools(newTestTool("tool2", "backend2")),
			withSampling(true))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps1, nil)
		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps2, nil)

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)
		assert.Len(t, result.Tools, 2)
		assert.Len(t, result.Resources, 1)
		assert.True(t, result.SupportsLogging)
		assert.True(t, result.SupportsSampling)
		assert.Equal(t, 2, result.Metadata.BackendCount)
		assert.Equal(t, 2, result.Metadata.ToolCount)
		assert.Equal(t, 1, result.Metadata.ResourceCount)
		assert.Nil(t, result.UnavailableLists, "no backend reported an unavailable list")
	})

	t.Run("reports each backend's unavailable lists", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{newTestBackend("backend1"), newTestBackend("backend2")}
		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
				caps := newTestCapabilityList(withTools(newTestTool("tool-"+target.WorkloadID, target.WorkloadID)))
				if target.WorkloadID == "backend1" {
					caps.UnavailableLists = []string{"prompts/list"}
				}
				return caps, nil
			}).Times(2)

		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"backend1": {"prompts/list"}}, result.UnavailableLists)
	})
}

func TestDefaultAggregator_ExcludeAllTools(t *testing.T) {
	t.Parallel()

	// NOTE: ExcludeAll is applied in MergeCapabilities, NOT in QueryCapabilities.
	// This allows the routing table to contain all tools (for composite tools)
	// while only filtering the advertised tools list.

	t.Run("QueryCapabilities returns all tools even with global excludeAllTools", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backend := newTestBackend("backend1", withBackendName("Backend 1"))

		// Backend returns tools - they should still be returned by QueryCapabilities
		// because ExcludeAll is applied later in MergeCapabilities
		expectedCaps := newTestCapabilityList(
			withTools(newTestTool("test_tool", "backend1")),
			withResources(newTestResource("test://resource", "backend1")),
			withPrompts(newTestPrompt("test_prompt", "backend1")),
			withLogging(true))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(expectedCaps, nil)

		// Create aggregator with ExcludeAllTools: true
		aggregationConfig := &config.AggregationConfig{
			ExcludeAllTools: true,
		}
		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.QueryCapabilities(context.Background(), backend)

		require.NoError(t, err)
		assert.Equal(t, "backend1", result.BackendID)
		// Tools should still be present (ExcludeAll is applied in MergeCapabilities)
		assert.Len(t, result.Tools, 1)
		assert.Equal(t, "test_tool", result.Tools[0].Name)
		// Resources and prompts should be preserved
		assert.Len(t, result.Resources, 1)
		assert.Len(t, result.Prompts, 1)
		assert.True(t, result.SupportsLogging)
	})

	t.Run("global excludeAllTools false allows tools through", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backend := newTestBackend("backend1", withBackendName("Backend 1"))

		expectedCaps := newTestCapabilityList(
			withTools(newTestTool("test_tool", "backend1")))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(expectedCaps, nil)

		// Create aggregator with ExcludeAllTools: false (default)
		aggregationConfig := &config.AggregationConfig{
			ExcludeAllTools: false,
		}
		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.QueryCapabilities(context.Background(), backend)

		require.NoError(t, err)
		// Tools should come through
		assert.Len(t, result.Tools, 1)
		assert.Equal(t, "test_tool", result.Tools[0].Name)
	})

	t.Run("nil aggregationConfig allows tools through", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backend := newTestBackend("backend1", withBackendName("Backend 1"))

		expectedCaps := newTestCapabilityList(
			withTools(newTestTool("test_tool", "backend1")))

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(expectedCaps, nil)

		// Create aggregator with nil aggregationConfig (default behavior)
		agg := NewDefaultAggregator(mockClient, nil, nil, nil)
		result, err := agg.QueryCapabilities(context.Background(), backend)

		require.NoError(t, err)
		// Tools should come through
		assert.Len(t, result.Tools, 1)
		assert.Equal(t, "test_tool", result.Tools[0].Name)
	})
}

func TestDefaultAggregator_ExcludeAllPreservesRoutingTableForCompositeTools(t *testing.T) {
	t.Parallel()

	// This test verifies that ExcludeAll only affects the advertised tools list,
	// NOT the routing table. This is important because composite tools need to
	// route to backend tools that may be excluded from direct client access.
	//
	// Use case: A vMCP server may want to hide raw backend tools from MCP clients
	// (using ExcludeAll) while still allowing curated composite tool workflows
	// to use those backend tools internally.

	t.Run("per-workload excludeAll preserves routing table for composite tools", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("github", withBackendName("GitHub")),
		}

		// Backend has tools that should be available for composite tools
		caps := newTestCapabilityList(
			withTools(
				newTestTool("create_issue", "github"),
				newTestTool("list_issues", "github"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Configure ExcludeAll for the github backend
		aggregationConfig := &config.AggregationConfig{
			Tools: []*config.WorkloadToolConfig{
				{
					Workload:   "github",
					ExcludeAll: true,
				},
			},
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// Advertised tools should be empty (excluded from MCP clients)
		assert.Empty(t, result.Tools, "ExcludeAll should hide tools from MCP clients")

		// BUT the routing table should still contain the tools (for composite tools)
		assert.NotNil(t, result.RoutingTable)
		assert.Contains(t, result.RoutingTable.Tools, "create_issue",
			"Routing table should contain excluded tools for composite tool use")
		assert.Contains(t, result.RoutingTable.Tools, "list_issues",
			"Routing table should contain excluded tools for composite tool use")

		// Verify the routing targets are properly configured
		createIssueTarget := result.RoutingTable.Tools["create_issue"]
		assert.NotNil(t, createIssueTarget)
		assert.Equal(t, "github", createIssueTarget.WorkloadID)
	})

	t.Run("global excludeAllTools preserves routing table for composite tools", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("slack", withBackendName("Slack")),
		}

		// Backend has tools
		caps := newTestCapabilityList(
			withTools(
				newTestTool("send_message", "slack"),
				newTestTool("list_channels", "slack"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Configure global ExcludeAllTools
		aggregationConfig := &config.AggregationConfig{
			ExcludeAllTools: true,
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// Advertised tools should be empty
		assert.Empty(t, result.Tools, "Global ExcludeAllTools should hide all tools from MCP clients")

		// BUT routing table should still contain tools for composite tools
		assert.NotNil(t, result.RoutingTable)
		assert.Contains(t, result.RoutingTable.Tools, "send_message",
			"Routing table should contain globally excluded tools for composite tool use")
		assert.Contains(t, result.RoutingTable.Tools, "list_channels",
			"Routing table should contain globally excluded tools for composite tool use")
	})
}

// TestDefaultAggregator_FilterRemovesToolsFromRoutingTable demonstrates the bug where
// Filter removes tools from BOTH the advertised list AND the routing table, unlike
// ExcludeAll which only removes from the advertised list.
//
// This is a bug - Filter should behave like ExcludeAll and preserve tools in the
// routing table so composite tools can still use them.
// See: https://github.com/stacklok/toolhive/issues/3636
func TestDefaultAggregator_FilterPreservesRoutingTableForCompositeTools(t *testing.T) {
	t.Parallel()

	t.Run("filter hides tools from MCP clients but preserves routing table for composite tools", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("arxiv", withBackendName("ArXiv")),
		}

		// Backend has multiple tools
		caps := newTestCapabilityList(
			withTools(
				newTestTool("search_papers", "arxiv"),
				newTestTool("download_paper", "arxiv"),
				newTestTool("read_paper", "arxiv"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Configure Filter to only expose "research_topic" (a composite tool name)
		// This simulates the user's use case from issue #3636
		aggregationConfig := &config.AggregationConfig{
			Tools: []*config.WorkloadToolConfig{
				{
					Workload: "arxiv",
					// Filter to only show a composite tool (not the backend tools)
					// Note: "research_topic" wouldn't match any backend tool
					Filter: []string{"research_topic"},
				},
			},
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// Advertised tools should be empty (filtered out) - Filter hides from MCP clients
		assert.Empty(t, result.Tools, "Filter should hide tools from MCP clients")

		// CORRECT: The routing table DOES contain the tools for composite tool use
		// (Fix for issue #3636 - Filter now behaves like ExcludeAll for routing)
		assert.NotNil(t, result.RoutingTable)

		// Filtered tools ARE in the routing table, so composite tools CAN use them
		assert.Contains(t, result.RoutingTable.Tools, "search_papers",
			"Filter preserves tools in routing table for composite tools")
		assert.Contains(t, result.RoutingTable.Tools, "download_paper",
			"Filter preserves tools in routing table for composite tools")
		assert.Contains(t, result.RoutingTable.Tools, "read_paper",
			"Filter preserves tools in routing table for composite tools")

		// Routing table has all tools available for composite workflows
		assert.Len(t, result.RoutingTable.Tools, 3,
			"Filter keeps all tools in routing table for composite tools")
	})

	t.Run("contrast with excludeAll which preserves routing table", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("arxiv", withBackendName("ArXiv")),
		}

		// Same backend with same tools
		caps := newTestCapabilityList(
			withTools(
				newTestTool("search_papers", "arxiv"),
				newTestTool("download_paper", "arxiv"),
				newTestTool("read_paper", "arxiv"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Use ExcludeAll instead of Filter - this is the workaround
		aggregationConfig := &config.AggregationConfig{
			Tools: []*config.WorkloadToolConfig{
				{
					Workload:   "arxiv",
					ExcludeAll: true,
				},
			},
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// Advertised tools should be empty (excluded from MCP clients)
		assert.Empty(t, result.Tools, "ExcludeAll should hide tools from MCP clients")

		// CORRECT: The routing table DOES contain the tools for composite tool use
		assert.NotNil(t, result.RoutingTable)
		assert.Contains(t, result.RoutingTable.Tools, "search_papers",
			"ExcludeAll preserves tools in routing table for composite tools")
		assert.Contains(t, result.RoutingTable.Tools, "download_paper",
			"ExcludeAll preserves tools in routing table for composite tools")
		assert.Contains(t, result.RoutingTable.Tools, "read_paper",
			"ExcludeAll preserves tools in routing table for composite tools")

		// Routing table has all tools available for composite workflows
		assert.Len(t, result.RoutingTable.Tools, 3,
			"ExcludeAll keeps all tools in routing table for composite tools")
	})

	t.Run("filter with partial matches advertises only matching tools", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("arxiv", withBackendName("ArXiv")),
		}

		// Backend has multiple tools
		caps := newTestCapabilityList(
			withTools(
				newTestTool("search_papers", "arxiv"),
				newTestTool("download_paper", "arxiv"),
				newTestTool("read_paper", "arxiv"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Filter to only expose search_papers (partial match)
		aggregationConfig := &config.AggregationConfig{
			Tools: []*config.WorkloadToolConfig{
				{
					Workload: "arxiv",
					Filter:   []string{"search_papers"},
				},
			},
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// Only search_papers should be advertised
		assert.Len(t, result.Tools, 1, "Only matching tool should be advertised")
		assert.Equal(t, "search_papers", result.Tools[0].Name)

		// ALL tools should still be in routing table for composite tools
		assert.NotNil(t, result.RoutingTable)
		assert.Contains(t, result.RoutingTable.Tools, "search_papers")
		assert.Contains(t, result.RoutingTable.Tools, "download_paper")
		assert.Contains(t, result.RoutingTable.Tools, "read_paper")
		assert.Len(t, result.RoutingTable.Tools, 3,
			"All tools should be in routing table regardless of filter")
	})

	t.Run("global excludeAllTools takes precedence over per-workload filter", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockClient := mocks.NewMockBackendClient(ctrl)
		backends := []vmcp.Backend{
			newTestBackend("arxiv", withBackendName("ArXiv")),
		}

		caps := newTestCapabilityList(
			withTools(
				newTestTool("search_papers", "arxiv"),
				newTestTool("download_paper", "arxiv"),
			),
		)

		mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(caps, nil)

		// Global ExcludeAllTools + per-workload Filter
		// ExcludeAllTools should take precedence
		aggregationConfig := &config.AggregationConfig{
			ExcludeAllTools: true, // Global exclusion
			Tools: []*config.WorkloadToolConfig{
				{
					Workload: "arxiv",
					Filter:   []string{"search_papers"}, // Would allow search_papers
				},
			},
		}

		agg := NewDefaultAggregator(mockClient, nil, aggregationConfig, nil)
		result, err := agg.AggregateCapabilities(context.Background(), backends)

		require.NoError(t, err)
		assert.NotNil(t, result)

		// NO tools should be advertised because global ExcludeAllTools takes precedence
		assert.Empty(t, result.Tools,
			"Global ExcludeAllTools should take precedence over per-workload Filter")

		// ALL tools should still be in routing table
		assert.Len(t, result.RoutingTable.Tools, 2)
	})
}

// TestDefaultAggregator_DefaultToolVisibilityDenyMixedBackends covers the motivating
// scenario for defaultToolVisibility (issue #6073): a group holding both a listed and
// an unlisted backend. Under "deny" the listed backend's tools are advertised and
// the unlisted backend contributes nothing — so adding a workload to the group no
// longer exposes it by default. Both backends' tools stay routable, keeping
// composite tools working over hidden ones.
func TestDefaultAggregator_DefaultToolVisibilityDenyMixedBackends(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	backends, capsByID := twoBackendCaps()
	mockClient := mocks.NewMockBackendClient(ctrl)
	expectListCapabilities(mockClient, capsByID)

	// backend1 is listed (opted in); backend2 is not mentioned at all.
	aggCfg := &config.AggregationConfig{
		DefaultToolVisibility: config.DefaultToolVisibilityDeny,
		Tools:                 []*config.WorkloadToolConfig{{Workload: "backend1"}},
	}

	agg := NewDefaultAggregator(mockClient, NewPrefixConflictResolver("{workload}_"), aggCfg, nil)
	result, err := agg.AggregateCapabilities(context.Background(), backends)
	require.NoError(t, err)
	require.NotNil(t, result)

	advertised := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		advertised = append(advertised, tool.Name)
	}
	assert.ElementsMatch(t, []string{"backend1_fetch", "backend1_tool_a"}, advertised,
		"only the listed backend's tools may be advertised under deny")
	for _, tool := range result.Tools {
		assert.Equalf(t, "backend1", tool.BackendID,
			"no unlisted backend's tool may be advertised, but %q was", tool.Name)
	}

	// Advertising-only: the unlisted backend stays fully routable so composite
	// tools can still reach it.
	require.NotNil(t, result.RoutingTable)
	assert.Len(t, result.RoutingTable.Tools, 4,
		"deny must not remove tools from the routing table")
	assert.Contains(t, result.RoutingTable.Tools, "backend2_tool_b",
		"an unlisted backend's tools remain routable for composite tools")
}

// TestDefaultAggregator_WarnsOnUnmatchedToolConfig pins the diagnostic for a typo
// in tools[].workload. Under deny a typo means the real backend has no entry and
// so contributes nothing, and the only other symptom is a short tools/list — the
// detection is what makes that debuggable.
func TestDefaultAggregator_WarnsOnUnmatchedToolConfig(t *testing.T) {
	t.Parallel()

	backends, _ := twoBackendCaps()

	t.Run("reports an entry matching no backend", func(t *testing.T) {
		t.Parallel()
		aggCfg := &config.AggregationConfig{
			DefaultToolVisibility: config.DefaultToolVisibilityDeny,
			Tools: []*config.WorkloadToolConfig{
				{Workload: "backend1"},
				{Workload: "backend1typo"},
			},
		}
		agg := NewDefaultAggregator(nil, NewPrefixConflictResolver("{workload}_"), aggCfg, nil)

		da, ok := agg.(*defaultAggregator)
		require.True(t, ok)
		assert.Equal(t, []string{"backend1typo"}, da.unmatchedToolConfigWorkloads(backends),
			"only the entry naming no backend in the group is reported")
	})

	t.Run("reports nothing when every entry matches", func(t *testing.T) {
		t.Parallel()
		aggCfg := &config.AggregationConfig{
			Tools: []*config.WorkloadToolConfig{{Workload: "backend1"}, {Workload: "backend2"}},
		}
		agg := NewDefaultAggregator(nil, NewPrefixConflictResolver("{workload}_"), aggCfg, nil)

		da, ok := agg.(*defaultAggregator)
		require.True(t, ok)
		assert.Empty(t, da.unmatchedToolConfigWorkloads(backends))
	})
}

func TestDefaultAggregator_PendingBackend(t *testing.T) {
	t.Parallel()

	needsAuth := authtypes.NewDelegatedAuthRequiredError("github", errors.New("needs authorization"))

	t.Run("QueryCapabilities marks the backend pending", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name string
			err  error
			cfg  *config.AggregationConfig
		}{
			{name: "bare", err: needsAuth},
			{name: "wrapped", err: fmt.Errorf("auth failed for backend: %w", needsAuth)},
			{
				name: "with tool overrides configured",
				err:  needsAuth,
				cfg: &config.AggregationConfig{Tools: []*config.WorkloadToolConfig{{
					Workload:  "backend1",
					Overrides: map[string]*config.ToolOverride{"x": {Name: "y"}},
				}}},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				mockClient := mocks.NewMockBackendClient(ctrl)
				mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(nil, tt.err)

				agg := NewDefaultAggregator(mockClient, nil, tt.cfg, nil)
				result, err := agg.QueryCapabilities(context.Background(), newTestBackend("backend1"))

				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, "backend1", result.BackendID)
				assert.Same(t, needsAuth, result.Pending)
				assert.Empty(t, result.Tools)
				assert.Empty(t, result.Resources)
				assert.Empty(t, result.Prompts)
			})
		}
	})

	t.Run("other errors still drop the backend", func(t *testing.T) {
		t.Parallel()
		elicitation, err := vmcp.NewURLElicitation("id-1", "https://example.com/connect", "Connect your account")
		require.NoError(t, err)
		elicitationErr, err := vmcp.NewURLElicitationRequiredError(elicitation)
		require.NoError(t, err)
		var typedNil *authtypes.DelegatedAuthRequiredError
		tests := []struct {
			name string
			err  error
		}{
			{name: "credential unavailable", err: authtypes.ErrDelegatedCredentialUnavailable},
			{
				name: "upstream token not found",
				err:  fmt.Errorf("provider %q: %w", "github", authtypes.ErrUpstreamTokenNotFound),
			},
			{name: "plain error", err: errors.New("connection failed")},
			{
				name: "authorization denial outranks the credential failure",
				err:  fmt.Errorf("%w: %w", vmcp.ErrAuthorizationFailed, needsAuth),
			},
			{
				name: "URL elicitation outranks the credential failure",
				err:  fmt.Errorf("%w: %w", elicitationErr, needsAuth),
			},
			{name: "typed nil credential error", err: fmt.Errorf("x: %w", typedNil)},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				mockClient := mocks.NewMockBackendClient(ctrl)
				mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(nil, tt.err)

				agg := NewDefaultAggregator(mockClient, nil, nil, nil)
				result, err := agg.QueryCapabilities(context.Background(), newTestBackend("backend1"))
				require.ErrorIs(t, err, tt.err)
				assert.Nil(t, result)

				mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(nil, tt.err)
				_, err = agg.AggregateCapabilities(context.Background(), []vmcp.Backend{newTestBackend("backend1")})
				require.ErrorIs(t, err, ErrNoBackendCapabilities)
			})
		}
	})

	t.Run("Resolve and Merge carry the pending backends", func(t *testing.T) {
		t.Parallel()
		agg := NewDefaultAggregator(nil, nil, nil, nil)
		capabilities := map[string]*BackendCapabilities{
			"pending": {BackendID: "pending", Pending: needsAuth},
			"healthy": {BackendID: "healthy", Tools: []vmcp.Tool{newTestTool("healthy_tool", "healthy")}},
		}

		resolved, err := agg.ResolveConflicts(context.Background(), capabilities)
		require.NoError(t, err)
		assert.Equal(t, map[string]*authtypes.DelegatedAuthRequiredError{"pending": needsAuth}, resolved.Pending)

		registry := vmcp.NewImmutableRegistry([]vmcp.Backend{newTestBackend("pending"), newTestBackend("healthy")})
		aggregated, err := agg.MergeCapabilities(context.Background(), resolved, registry)
		require.NoError(t, err)
		assert.Equal(t, resolved.Pending, aggregated.Pending)
	})

	t.Run("AggregateCapabilities reports pending backends", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name        string
			pending     []string
			failed      []string
			healthy     []string
			wantTools   []string
			wantPending map[string]*authtypes.DelegatedAuthRequiredError
		}{
			{
				name:        "pending-only set returns a view",
				pending:     []string{"backend1"},
				wantPending: map[string]*authtypes.DelegatedAuthRequiredError{"backend1": needsAuth},
			},
			{
				name:        "mixed pending and healthy backends",
				pending:     []string{"pending"},
				healthy:     []string{"healthy"},
				wantTools:   []string{"healthy_tool"},
				wantPending: map[string]*authtypes.DelegatedAuthRequiredError{"pending": needsAuth},
			},
			{
				name:        "one pending and one failed backend returns a view",
				pending:     []string{"pending"},
				failed:      []string{"failed"},
				wantPending: map[string]*authtypes.DelegatedAuthRequiredError{"pending": needsAuth},
			},
			{
				name:      "no pending backend leaves Pending nil",
				healthy:   []string{"backend1"},
				wantTools: []string{"backend1_tool"},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()
				ctrl := gomock.NewController(t)
				mockClient := mocks.NewMockBackendClient(ctrl)
				isPending := map[string]bool{}
				var backends []vmcp.Backend
				for _, id := range tt.pending {
					isPending[id] = true
					backends = append(backends, newTestBackend(id))
				}
				isFailed := map[string]bool{}
				for _, id := range tt.failed {
					isFailed[id] = true
					backends = append(backends, newTestBackend(id))
				}
				for _, id := range tt.healthy {
					backends = append(backends, newTestBackend(id))
				}
				mockClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
						if isFailed[target.WorkloadID] {
							return nil, errors.New("connection failed")
						}
						if isPending[target.WorkloadID] {
							return nil, needsAuth
						}
						return newTestCapabilityList(withTools(newTestTool(target.WorkloadID+"_tool", target.WorkloadID))), nil
					}).Times(len(backends))

				agg := NewDefaultAggregator(mockClient, nil, nil, nil)
				result, err := agg.AggregateCapabilities(context.Background(), backends)

				require.NoError(t, err)
				require.NotNil(t, result)
				var gotTools []string
				for _, tool := range result.Tools {
					gotTools = append(gotTools, tool.Name)
				}
				assert.Equal(t, tt.wantTools, gotTools)
				assert.Equal(t, tt.wantPending, result.Pending)
				assert.Nil(t, result.UnavailableLists, "a pending backend is not a failed listing")
			})
		}
	})
}
