// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

// expectAggregation wires reg.List + agg.AggregateCapabilities to return agg once.
func expectAggregation(m *coreMocks, agg *aggregator.AggregatedCapabilities) {
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{{ID: "be1", HealthStatus: vmcp.BackendHealthy}})
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil)
}

func TestCallTool_RoutesToBackend(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("tool_a")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"tool_a": target}},
	})

	want := &vmcp.ToolCallResult{StructuredContent: map[string]any{"result": "ok"}}
	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), "tool_a", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.CallTool(context.Background(), nil, "tool_a", map[string]any{"a": 1}, nil)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, testBackendID, got.BackendID, "CallTool must stamp the routed target's backend onto the result")
}

func TestCallTool_NotFound(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.CallTool(context.Background(), nil, "missing", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrNotFound)
}

// TestCallTool_RejectsUnadvertisedRoutableTool is the hidden-tool regression
// guard at the core boundary. The routing table intentionally holds EVERY backend
// tool, including ones hidden from tools/list by excludeAllTools, per-workload
// excludeAll, or filter, so that composite workflow steps can still reach them
// (#3636, aggregator/default_aggregator.go:349). Before this guard, CallTool
// resolved a name straight against that table, so a hidden tool was directly
// callable by name — its ErrNotFound contract was documented but unenforced.
//
// The Times(0) on the backend client is the real security assertion: an
// ErrNotFound alone would still pass if the call had already been forwarded to
// the backend and only the response discarded.
func TestCallTool_RejectsUnadvertisedRoutableTool(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		// "hidden" is routable but NOT advertised — exactly the shape excludeAll
		// and filter produce.
		Tools: []vmcp.Tool{backendTool("visible")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"visible": target,
			"hidden":  target,
		}},
	})

	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		Times(0)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.CallTool(context.Background(), nil, "hidden", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrNotFound,
		"a routable-but-unadvertised tool must not be directly callable")
}

func TestCallTool_CopyBeforeMutate(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		// Advertised as well as routable: CallTool holds a direct call to the
		// advertised view, so a routing-table-only entry would not reach the backend.
		Tools:        []vmcp.Tool{backendTool("tool_a")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"tool_a": target}},
	})

	// The backend client mutates the maps it receives; the caller's originals
	// must be untouched because CallTool forwards clones.
	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), "tool_a", gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, _ *vmcp.BackendTarget, _ string, args, meta map[string]any, _ map[string]string) (*vmcp.ToolCallResult, error) {
			args["injected"] = true
			meta["injected"] = true
			return &vmcp.ToolCallResult{}, nil
		})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	args := map[string]any{"a": 1}
	meta := map[string]any{"m": "n"}
	_, err = c.CallTool(context.Background(), nil, "tool_a", args, meta)
	require.NoError(t, err)

	assert.Equal(t, map[string]any{"a": 1}, args, "caller args must not be mutated")
	assert.Equal(t, map[string]any{"m": "n"}, meta, "caller meta must not be mutated")
}

func TestCallTool_CompositeWorkflow(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}}},
	}

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("be1.echo")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"be1.echo": target}},
	})

	// The composite workflow's single tool step routes to the backend through the
	// per-call composer built from the aggregated routing table.
	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), "be1.echo", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.CallTool(context.Background(), nil, "wf", nil, nil)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.False(t, got.IsError)
	assert.Equal(t, true, got.StructuredContent["ok"])
	assert.Empty(t, got.BackendID, "a composite tool has no single serving backend")
}

func TestCallTool_CompositeNotAccessible(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}}},
	}

	// Routing table does not contain be1.echo, so the composite is not reachable.
	expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	// A configured composite that cannot run now is unavailable, not unknown.
	_, err = c.CallTool(context.Background(), nil, "wf", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrBackendUnavailable)
	assert.NotErrorIs(t, err, vmcp.ErrNotFound)
}

// TestStepAnnotationResolver_DottedNameResolution (Q5) verifies that a
// composite-tool step reference using the "{workloadID}.{toolName}" dot
// convention resolves to the correct backend annotations through the routing
// table's resolved (prefixed) key. With prefix conflict resolution the routing
// table stores "be1_echo" while the step still references "be1.echo"; the
// resolver must match via WorkloadID + original capability name and return the
// annotations registered under the resolved name.
func TestStepAnnotationResolver_DottedNameResolution(t *testing.T) {
	t.Parallel()

	trueVal, falseVal := true, false
	backendAnn := &vmcp.ToolAnnotations{
		ReadOnlyHint:    &trueVal,
		DestructiveHint: &falseVal,
		OpenWorldHint:   &falseVal,
	}

	agg := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{
			{Name: "be1_echo", BackendID: testBackendID, Annotations: backendAnn},
		},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"be1_echo": {
				WorkloadID:             testBackendID,
				BaseURL:                "http://" + testBackendID + ":8080",
				OriginalCapabilityName: "echo",
			},
		}},
	}

	resolver := stepAnnotationResolver(agg)
	require.NotNil(t, resolver)

	// Dotted reference resolves to the prefixed routing-table key's annotations.
	got := resolver("be1.echo")
	require.NotNil(t, got, "dotted step ref must resolve through the routing table")
	assert.Same(t, backendAnn, got, "resolved annotations must come from the resolved (prefixed) tool name")

	// The resolved key itself also resolves (exact-match fast path).
	assert.Same(t, backendAnn, resolver("be1_echo"))

	// An unknown step tool resolves to nil (treated conservatively upstream).
	assert.Nil(t, resolver("be1.unknown"))
}

func TestReadResource(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Resources: map[string]*vmcp.BackendTarget{"file://a": target}},
	})

	want := &vmcp.ResourceReadResult{Contents: []vmcp.ResourceContent{{URI: "file://a", Text: "hi"}}}
	m.client.EXPECT().ReadResource(gomock.Any(), gomock.Any(), "file://a").Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.ReadResource(context.Background(), nil, "file://a")
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, testBackendID, got.BackendID, "ReadResource must stamp the routed target's backend onto the result")
}

func TestReadResource_NotFound(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.ReadResource(context.Background(), nil, "file://missing")
	assert.ErrorIs(t, err, vmcp.ErrNotFound)
}

func TestReadResource_OverCapNotFound(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	uri := strings.Repeat("a", vmcp.MaxResourceURILength+1)
	_, err = c.ReadResource(context.Background(), nil, uri)
	assert.ErrorIs(t, err, vmcp.ErrNotFound)
	assert.Less(t, len(err.Error()), 256, "over-cap URI must not be echoed in the error")
}

func TestGetPrompt(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Prompts: map[string]*vmcp.BackendTarget{"p1": target}},
	})

	want := &vmcp.PromptGetResult{Description: "a prompt"}
	m.client.EXPECT().GetPrompt(gomock.Any(), gomock.Any(), "p1", gomock.Any()).Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.GetPrompt(context.Background(), nil, "p1", map[string]any{"x": 1})
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, testBackendID, got.BackendID, "GetPrompt must stamp the routed target's backend onto the result")
}

func TestGetPrompt_CopyBeforeMutate(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Prompts: map[string]*vmcp.BackendTarget{"p1": target}},
	})

	// The backend client mutates the args it receives; the caller's original must be
	// untouched because GetPrompt forwards a clone (parity with CallTool).
	m.client.EXPECT().
		GetPrompt(gomock.Any(), gomock.Any(), "p1", gomock.Any()).
		DoAndReturn(func(_ context.Context, _ *vmcp.BackendTarget, _ string, args map[string]any) (*vmcp.PromptGetResult, error) {
			args["injected"] = true
			return &vmcp.PromptGetResult{}, nil
		})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	args := map[string]any{"x": 1}
	_, err = c.GetPrompt(context.Background(), nil, "p1", args)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"x": 1}, args, "caller args must not be mutated")
}

func TestGetPrompt_NotFound(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.GetPrompt(context.Background(), nil, "missing", nil)
	assert.ErrorIs(t, err, vmcp.ErrNotFound)
}

// TestCallTool_ResolvesRenamedTool exercises the conflict-resolution name path:
// the advertised and routing-table name is the prefixed resolved name
// ("be1_echo") whose target carries a non-empty OriginalCapabilityName. The core
// forwards the advertised name to the client, which owns the translation to the
// backend's capability name ("echo").
//
// The second leg pins the narrowing this test used to contradict: RouteTool also
// accepts the "{workloadID}.{toolName}" alias ("be1.echo",
// router.ResolveToolRef), but an alias is not an ADVERTISED name, so a
// direct CallTool on it is ErrNotFound. The alias exists for composite workflow
// step definitions and still resolves there, inside the composer — the step path
// never enters CallTool. Note that TestCallTool_CompositeWorkflow does NOT cover
// the alias fallback: it registers "be1.echo" as an exact routing-table key, so
// RouteTool's fast path answers and the fallback never runs. The third leg below
// is what actually drives it.
func TestCallTool_ResolvesRenamedTool(t *testing.T) {
	t.Parallel()

	target := &vmcp.BackendTarget{WorkloadID: "be1", OriginalCapabilityName: "echo", BaseURL: "http://be1:8080"}
	caps := func() *aggregator.AggregatedCapabilities {
		return &aggregator.AggregatedCapabilities{
			Tools:        []vmcp.Tool{{Name: "be1_echo", BackendID: "be1"}},
			RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"be1_echo": target}},
		}
	}

	t.Run("advertised resolved name routes to the backend", func(t *testing.T) {
		t.Parallel()
		cfg, m := baseConfig(t)
		expectAggregation(m, caps())

		m.client.EXPECT().
			CallTool(gomock.Any(), target, "be1_echo", gomock.Any(), gomock.Any(), gomock.Any()).
			Return(&vmcp.ToolCallResult{}, nil)

		c, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })

		_, err = c.CallTool(context.Background(), nil, "be1_echo", nil, nil)
		require.NoError(t, err)
	})

	t.Run("dot alias of an advertised tool is not directly callable", func(t *testing.T) {
		t.Parallel()
		cfg, m := baseConfig(t)
		expectAggregation(m, caps())

		// No client EXPECT: the alias must be rejected before any backend call.
		c, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })

		_, err = c.CallTool(context.Background(), nil, "be1.echo", nil, nil)
		assert.ErrorIs(t, err, vmcp.ErrNotFound,
			"the routing-table alias is not an advertised name, so a direct call must not resolve it")
	})

	// The guarantee the alias actually exists for, and the only test in the suite
	// that drives RouteTool's dot-convention resolution (router.ResolveToolRef)
	// rather than its exact-key fast path: a workflow step written "be1.echo"
	// still resolves after conflict resolution rekeyed the table to "be1_echo".
	// Without this leg, rejecting the alias for direct calls would leave the
	// fallback with no coverage at all.
	t.Run("composite step reaches the backend through the dot-alias fallback", func(t *testing.T) {
		t.Parallel()
		cfg, m := baseConfig(t)
		cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
			"wf": {Name: "wf", Steps: []composer.WorkflowStep{
				{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"},
			}},
		}
		expectAggregation(m, caps())

		// The step's "be1.echo" is NOT a routing-table key (the table holds only
		// "be1_echo"), so reaching the backend here proves the fallback resolved it.
		m.client.EXPECT().
			CallTool(gomock.Any(), target, "be1.echo", gomock.Any(), gomock.Any(), gomock.Any()).
			Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil)

		c, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })

		_, err = c.CallTool(context.Background(), nil, "wf", nil, nil)
		require.NoError(t, err)
	})
}

// TestCompositeShadowsBackendTool_AdvertisedEqualsExecuted is the parity guard
// for a composite named like a backend tool: ListTools advertises the composite,
// not the backend tool, and CallTool runs the composite for that name. Its step
// still reaches the backend through the routing table, and the backend tool of
// the same name is never called directly.
func TestCompositeShadowsBackendTool_AdvertisedEqualsExecuted(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"shared": {Name: "shared", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}}},
	}

	beTarget := &vmcp.BackendTarget{WorkloadID: "be1", BaseURL: "http://be1:8080"}
	agg := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "shared", BackendID: "be1"}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"shared":   beTarget,
			"be1.echo": beTarget,
		}},
	}
	// Two aggregations: one for ListTools, one for CallTool.
	m.reg.EXPECT().List(gomock.Any()).Return(nil).Times(2)
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil).Times(2)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	tools, err := c.ListTools(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, tools, 1)
	assert.Equal(t, "shared", tools[0].Name)
	assert.Empty(t, tools[0].BackendID, "the listed tool is the composite, not the backend tool")

	// Only the composite's step reaches the backend; a direct call to the
	// backend's "shared" would be an unexpected mock call.
	m.client.EXPECT().CallTool(gomock.Any(), beTarget, "be1.echo", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"from": "step"}}, nil)

	_, err = c.CallTool(context.Background(), nil, "shared", nil, nil)
	require.NoError(t, err)
}

// TestCompositeNameShadowing covers a backend tool named like a composite. A
// served composite hides the backend tool and the other composites stay; a
// composite can wrap the backend tool it hides; a withheld composite still
// hides it, so the name is not listed at all.
func TestCompositeNameShadowing(t *testing.T) {
	t.Parallel()

	stepOn := func(tool string) []composer.WorkflowStep {
		return []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: tool}}
	}

	tests := []struct {
		name      string
		defs      map[string]*composer.WorkflowDefinition
		advertise []vmcp.Tool
		// wantTools lists name@backend; a composite has no backend.
		wantTools []string
	}{
		{
			name: "served composite hides the backend tool and others stay",
			defs: map[string]*composer.WorkflowDefinition{
				"shared": {Name: "shared", Steps: stepOn("be1.echo")},
				"other":  {Name: "other", Steps: stepOn("be1.echo")},
			},
			advertise: []vmcp.Tool{{Name: "shared", BackendID: "be1"}, {Name: "be1.echo", BackendID: "be1"}},
			wantTools: []string{"be1.echo@be1", "other@", "shared@"},
		},
		{
			name: "composite wrapping the backend tool it hides is served",
			defs: map[string]*composer.WorkflowDefinition{
				"shared": {Name: "shared", Steps: stepOn("shared")},
			},
			advertise: []vmcp.Tool{{Name: "shared", BackendID: "be1"}},
			wantTools: []string{"shared@"},
		},
		{
			name: "withheld composite still hides the backend tool",
			defs: map[string]*composer.WorkflowDefinition{
				"shared": {Name: "shared", Steps: stepOn("missing.tool")},
			},
			advertise: []vmcp.Tool{{Name: "shared", BackendID: "be1"}, {Name: "be1.echo", BackendID: "be1"}},
			wantTools: []string{"be1.echo@be1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			cfg.WorkflowDefs = tt.defs

			beTarget := &vmcp.BackendTarget{WorkloadID: "be1", BaseURL: "http://be1:8080"}
			expectAggregation(m, &aggregator.AggregatedCapabilities{
				Tools: tt.advertise,
				RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
					"shared":   beTarget,
					"be1.echo": beTarget,
				}},
			})

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			tools, err := c.ListTools(context.Background(), nil)
			require.NoError(t, err)
			names := make([]string, 0, len(tools))
			for i := range tools {
				names = append(names, tools[i].Name+"@"+tools[i].BackendID)
			}
			slices.Sort(names)
			assert.Equal(t, tt.wantTools, names)
		})
	}
}

// TestCompositeAnnotationContradiction_AdvertisedEqualsExecuted is the parity
// guard for annotation drop: a composite whose explicit annotations contradict
// the derived floor is omitted from ListTools and must also be uncallable via
// CallTool (ErrBackendUnavailable: it is configured but cannot run). No backend CallTool expectation is set — if the
// composite incorrectly remains executable, CallTool would hit the composer and
// invoke the backend, failing the mock.
func TestCompositeAnnotationContradiction_AdvertisedEqualsExecuted(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {
			Name: "wf",
			// Optimistic readOnlyHint against a silent backend (nil annotations →
			// fail-closed floor with readOnly=false) is a contradiction → drop.
			Annotations: &config.ToolAnnotationsOverride{ReadOnlyHint: boolPtr(true)},
			Steps:       []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}},
		},
	}

	beTarget := backendTarget()
	// Backend tool has nil Annotations → silent backend → conservative floor.
	agg := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "be1.echo", BackendID: testBackendID}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"be1.echo": beTarget,
		}},
	}
	// Two aggregations: one for ListTools, one for CallTool.
	m.reg.EXPECT().List(gomock.Any()).Return(nil).Times(2)
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil).Times(2)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	tools, err := c.ListTools(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, tools, 1)
	assert.Equal(t, "be1.echo", tools[0].Name)
	assert.Equal(t, testBackendID, tools[0].BackendID)

	// No m.client.EXPECT().CallTool — a regression that executes the workflow
	// would call the backend and fail the mock controller.
	_, err = c.CallTool(context.Background(), nil, "wf", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrBackendUnavailable,
		"contradicting composite must be uncallable; advertised equals executed")
}

// TestCompositeNameConflict_WithheldComposite_NeverRunsBackendTool covers a
// composite named like a backend tool that is withheld in the current view:
// by the annotation guardrail, or because a step's backend left the healthy
// view. The name still belongs to the composite: ListTools lists neither tool,
// and CallTool answers ErrBackendUnavailable without calling the backend tool
// with the composite's arguments.
func TestCompositeNameConflict_WithheldComposite_NeverRunsBackendTool(t *testing.T) {
	t.Parallel()

	beTarget := backendTarget()
	tests := []struct {
		name string
		def  *composer.WorkflowDefinition
	}{
		{
			name: "annotation contradiction",
			def: &composer.WorkflowDefinition{
				Name:        "be1.echo",
				Annotations: &config.ToolAnnotationsOverride{ReadOnlyHint: boolPtr(true)},
				Steps:       []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}},
			},
		},
		{
			name: "step backend not in the healthy view",
			def: &composer.WorkflowDefinition{
				Name: "be1.echo",
				Steps: []composer.WorkflowStep{
					{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"},
					{ID: "s2", Type: composer.StepTypeTool, Tool: "slack.notify", DependsOn: []string{"s1"}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{"be1.echo": tt.def}

			agg := &aggregator.AggregatedCapabilities{
				Tools: []vmcp.Tool{{Name: "be1.echo", BackendID: testBackendID}},
				RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
					"be1.echo": beTarget,
				}},
			}
			// Two aggregations: one for ListTools, one for CallTool.
			m.reg.EXPECT().List(gomock.Any()).Return(nil).Times(2)
			m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil).Times(2)
			m.client.EXPECT().
				CallTool(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				Times(0)

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			tools, err := c.ListTools(context.Background(), nil)
			require.NoError(t, err)
			assert.Empty(t, tools, "the withheld composite still hides the backend tool")

			_, err = c.CallTool(context.Background(), nil, "be1.echo", map[string]any{"x": 1}, nil)
			require.ErrorIs(t, err, vmcp.ErrBackendUnavailable)
		})
	}
}

// TestComplete_RoutesPromptRef verifies a ref/prompt completion resolves the
// backend through the prompts routing table and forwards to the backend client.
func TestComplete_RoutesPromptRef(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := backendTarget()
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{Prompts: map[string]*vmcp.BackendTarget{"p1": target}},
	})

	want := &vmcp.CompletionResult{Values: []string{"alpha", "beta"}, Total: 2}
	ref := vmcp.CompletionRef{Type: vmcp.CompletionRefTypePrompt, Name: "p1"}
	m.client.EXPECT().
		Complete(gomock.Any(), target, ref, "arg", "a", gomock.Any()).
		Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.Complete(t.Context(), nil, ref, "arg", "a", nil)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestComplete_RoutesResourceTemplateRef verifies a ref/resource completion resolves
// the backend through the resource-templates routing table and forwards to the
// backend client. Per the MCP spec a ref/resource carries the URI TEMPLATE STRING
// itself (ResourceTemplateReference's uri is "@format uri-template"), which a
// template does not match by expansion — the router must route the exact template
// string to its backend. An expanded URI still routes via template matching.
func TestComplete_RoutesResourceTemplateRef(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		uri  string
	}{
		{
			name: "template string (spec form)",
			uri:  "file:///logs/{date}.txt",
		},
		{
			name: "expanded URI (template expansion match)",
			uri:  "file:///logs/2025-01-01.txt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)

			target := backendTarget()
			expectAggregation(m, &aggregator.AggregatedCapabilities{
				RoutingTable: &vmcp.RoutingTable{
					ResourceTemplates: map[string]*vmcp.BackendTarget{"file:///logs/{date}.txt": target},
				},
			})

			want := &vmcp.CompletionResult{Values: []string{"2025-01-01.txt"}}
			ref := vmcp.CompletionRef{Type: vmcp.CompletionRefTypeResource, URI: tc.uri}
			m.client.EXPECT().
				Complete(gomock.Any(), target, ref, "date", "2025", gomock.Any()).
				Return(want, nil)

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			got, err := c.Complete(t.Context(), nil, ref, "date", "2025", nil)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

// TestComplete_UnroutableRefReturnsEmpty covers the lenient-completion contract:
// an unroutable prompt ref, an unroutable resource ref, and an unknown ref type all
// yield a non-nil empty result rather than an error, and never reach the backend.
func TestComplete_UnroutableRefReturnsEmpty(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ref  vmcp.CompletionRef
	}{
		{
			name: "unknown prompt",
			ref:  vmcp.CompletionRef{Type: vmcp.CompletionRefTypePrompt, Name: "missing"},
		},
		{
			name: "unmatched resource",
			ref:  vmcp.CompletionRef{Type: vmcp.CompletionRefTypeResource, URI: "file:///nope"},
		},
		{
			name: "unknown ref type",
			ref:  vmcp.CompletionRef{Type: "ref/bogus", Name: "x"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			// Empty routing table: nothing routes. No client.Complete expectation, so
			// a forwarded call would fail the test.
			expectAggregation(m, &aggregator.AggregatedCapabilities{RoutingTable: &vmcp.RoutingTable{}})

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			got, err := c.Complete(t.Context(), nil, tc.ref, "arg", "", nil)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Empty(t, got.Values)
		})
	}
}

// TestComplete_AdmissionDenied verifies a completion ref whose referenced capability
// is denied by admission returns ErrAuthorizationFailed without reaching the backend,
// for both a prompt ref (get-side decision) and a resource ref (read-side decision).
func TestComplete_AdmissionDenied(t *testing.T) {
	t.Parallel()

	t.Run("prompt ref denied", func(t *testing.T) {
		t.Parallel()
		cfg, m := baseConfig(t)
		cfg.ServerName = "test-vmcp"
		cfg.Authz = cedarAuthzConfig(t,
			`permit(principal, action == Action::"get_prompt", resource == Prompt::"allowed");`)

		m.reg.EXPECT().List(gomock.Any()).
			Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
		m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
			RoutingTable: &vmcp.RoutingTable{Prompts: map[string]*vmcp.BackendTarget{"denied": backendTarget()}},
		}, nil).AnyTimes()

		c, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })

		ref := vmcp.CompletionRef{Type: vmcp.CompletionRefTypePrompt, Name: "denied"}
		_, err = c.Complete(t.Context(), cedarIdentity(), ref, "arg", "", nil)
		assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)
	})

	t.Run("resource ref denied", func(t *testing.T) {
		t.Parallel()
		cfg, m := baseConfig(t)
		cfg.ServerName = "test-vmcp"
		cfg.Authz = cedarAuthzConfig(t,
			`permit(principal, action == Action::"read_resource", resource == Resource::"file:///ok");`)

		m.reg.EXPECT().List(gomock.Any()).
			Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
		m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
			RoutingTable: &vmcp.RoutingTable{
				ResourceTemplates: map[string]*vmcp.BackendTarget{"file:///{name}": backendTarget()},
			},
		}, nil).AnyTimes()

		c, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })

		ref := vmcp.CompletionRef{Type: vmcp.CompletionRefTypeResource, URI: "file:///secret"}
		_, err = c.Complete(t.Context(), cedarIdentity(), ref, "name", "", nil)
		assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)
	})
}

// stubComposer is a configurable composer.Composer for unit-testing
// executeComposite's result/error conversion without the real workflow engine.
type stubComposer struct {
	result *composer.WorkflowResult
	err    error
}

func (s stubComposer) ExecuteWorkflow(
	_ context.Context, _ *composer.WorkflowDefinition, _ map[string]any,
) (*composer.WorkflowResult, error) {
	return s.result, s.err
}
func (stubComposer) ValidateWorkflow(_ context.Context, _ *composer.WorkflowDefinition) error {
	return nil
}
func (stubComposer) GetWorkflowStatus(_ context.Context, _ string) (*composer.WorkflowStatus, error) {
	return nil, nil
}
func (stubComposer) CancelWorkflow(_ context.Context, _ string) error { return nil }

func TestExecuteComposite(t *testing.T) {
	t.Parallel()

	def := &composer.WorkflowDefinition{Name: "wf"}

	tests := []struct {
		name        string
		composer    stubComposer
		wantIsError bool
		wantMsg     string // substring expected in the error content
		wantOutput  map[string]any
	}{
		{
			name:        "success",
			composer:    stubComposer{result: &composer.WorkflowResult{Output: map[string]any{"k": "v"}}},
			wantIsError: false,
			wantOutput:  map[string]any{"k": "v"},
		},
		{
			name:        "execution error",
			composer:    stubComposer{err: errors.New("boom")},
			wantIsError: true,
			wantMsg:     "Workflow execution failed",
		},
		{
			name:        "timeout",
			composer:    stubComposer{err: context.DeadlineExceeded},
			wantIsError: true,
			wantMsg:     "timeout",
		},
		{
			name:        "nil result",
			composer:    stubComposer{},
			wantIsError: true,
			wantMsg:     "nil result",
		},
		{
			name:        "result carries error",
			composer:    stubComposer{result: &composer.WorkflowResult{Error: errors.New("step failed")}},
			wantIsError: true,
			wantMsg:     "Workflow error",
		},
		{
			name: "marshal failure",
			// A channel is not JSON-serializable, forcing json.Marshal(Output) to fail.
			composer:    stubComposer{result: &composer.WorkflowResult{Output: map[string]any{"ch": make(chan int)}}},
			wantIsError: true,
			wantMsg:     "failed to marshal output",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := executeComposite(context.Background(), nil, tt.composer, def, nil)
			require.NoError(t, err) // workflow failures are returned as IsError results, not errors
			require.NotNil(t, got)
			assert.Equal(t, tt.wantIsError, got.IsError)
			if tt.wantMsg != "" {
				require.NotEmpty(t, got.Content)
				assert.Contains(t, got.Content[0].Text, tt.wantMsg)
			}
			if tt.wantOutput != nil {
				assert.Equal(t, tt.wantOutput, got.StructuredContent)
			}
		})
	}
}

// TestExecuteComposite_URLElicitationFromStepFlattens pins AC4.3: a workflow
// step that returns the URL elicitation answer does not surface it at the
// render seam. executeComposite flattens it into an isError workflow failure
// whose text is the answer's URL-free Error(), whichever way the engine
// reports the step failure.
func TestExecuteComposite_URLElicitationFromStepFlattens(t *testing.T) {
	t.Parallel()

	elicitation, err := vmcp.NewURLElicitation("github", "https://connect.example.com/github", "Reconnect GitHub")
	require.NoError(t, err)
	answer, err := vmcp.NewURLElicitationRequiredError(elicitation)
	require.NoError(t, err)
	stepErr := fmt.Errorf("step %q failed: %w", "fetch", answer)

	def := &composer.WorkflowDefinition{Name: "wf"}
	for name, c := range map[string]stubComposer{
		"execution error":      {err: stepErr},
		"result carries error": {result: &composer.WorkflowResult{Error: stepErr}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := executeComposite(context.Background(), nil, c, def, nil)
			require.NoError(t, err, "the answer must not escape as an error the render seam would see")
			require.NotNil(t, got)
			assert.True(t, got.IsError)
			require.Len(t, got.Content, 1)
			assert.Contains(t, got.Content[0].Text, "Reconnect GitHub")
			assert.NotContains(t, got.Content[0].Text, "connect.example.com")
		})
	}
}

// TestExecuteComposite_DelegatedCredentialFailure pins that a workflow failing
// on a delegated credential returns the bare delegated error, without workflow
// or step context, so the protocol renderers answer it as they answer a direct
// call. A failure that also carries a denial or a URL elicitation answer, both
// of which outrank it, is still flattened.
func TestExecuteComposite_DelegatedCredentialFailure(t *testing.T) {
	t.Parallel()

	elicitation, err := vmcp.NewURLElicitation("github", "https://connect.example.com/github", "Reconnect GitHub")
	require.NoError(t, err)
	answer, err := vmcp.NewURLElicitationRequiredError(elicitation)
	require.NoError(t, err)
	authReq := authtypes.NewDelegatedAuthRequiredError("github", errors.New("private cause"))
	unavailable := authtypes.ErrDelegatedCredentialUnavailable
	stepErr := func(cause error) error {
		return fmt.Errorf("%w: tool %s in step %s: %w", composer.ErrToolCallFailed, "be1.fetch", "fetch", cause)
	}

	def := &composer.WorkflowDefinition{Name: "wf"}
	tests := []struct {
		name     string
		cause    error
		wantErr  error
		wantText string
	}{
		{name: "authorization required", cause: authReq, wantErr: authReq},
		{name: "unavailable", cause: unavailable, wantErr: unavailable},
		{name: "URL elicitation answer outranks it", cause: errors.Join(authReq, answer), wantText: "Reconnect GitHub"},
		{name: "denial outranks it", cause: errors.Join(vmcp.ErrAuthorizationFailed, unavailable), wantText: "authorization failed"},
	}
	for _, tt := range tests {
		for report, c := range map[string]stubComposer{
			"execution error":      {err: stepErr(tt.cause)},
			"result carries error": {result: &composer.WorkflowResult{Error: stepErr(tt.cause)}},
		} {
			t.Run(tt.name+"/"+report, func(t *testing.T) {
				t.Parallel()
				got, err := executeComposite(context.Background(), nil, c, def, nil)
				if tt.wantErr != nil {
					require.Nil(t, got)
					assert.Same(t, tt.wantErr, err)
					assert.NotContains(t, err.Error(), "fetch")
					return
				}
				require.NoError(t, err)
				require.NotNil(t, got)
				assert.True(t, got.IsError)
				require.Len(t, got.Content, 1)
				assert.Contains(t, got.Content[0].Text, tt.wantText)
			})
		}
	}
}
