// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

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
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
)

// signInBackends describes the backends of one test: a backend with a non-empty
// pending provider answers with a delegated-auth error, the others list tools.
type signInBackends struct {
	tools   map[string][]string
	pending map[string]string
	// failing backends fail discovery with an error that is not a delegated-auth error.
	failing []string
}

func (b signInBackends) list() []vmcp.Backend {
	ids := map[string]struct{}{}
	for id := range b.tools {
		ids[id] = struct{}{}
	}
	for id := range b.pending {
		ids[id] = struct{}{}
	}
	for _, id := range b.failing {
		ids[id] = struct{}{}
	}
	out := make([]vmcp.Backend, 0, len(ids))
	for id := range ids {
		out = append(out, newTestBackend(id))
	}
	return out
}

func aggregateSignIn(
	t *testing.T,
	cfg *config.AggregationConfig,
	be signInBackends,
	opts ...Option,
) *AggregatedCapabilities {
	t.Helper()
	ctrl := gomock.NewController(t)
	client := mocks.NewMockBackendClient(ctrl)
	client.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
			if slices.Contains(be.failing, target.WorkloadID) {
				return nil, errors.New("backend down")
			}
			if provider, ok := be.pending[target.WorkloadID]; ok {
				return nil, authtypes.NewDelegatedAuthRequiredError(provider, nil)
			}
			var tools []vmcp.Tool
			for _, name := range be.tools[target.WorkloadID] {
				tools = append(tools, newTestTool(name, target.WorkloadID))
			}
			return newTestCapabilityList(withTools(tools...)), nil
		}).AnyTimes()

	resolver, err := NewConflictResolver(cfg)
	require.NoError(t, err)
	agg := NewDefaultAggregator(client, resolver, cfg, nil, opts...)
	result, err := agg.AggregateCapabilities(context.Background(), be.list())
	require.NoError(t, err)
	return result
}

func prefixCfg(format string) *config.AggregationConfig {
	cfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyPrefix}
	if format != "" {
		cfg.ConflictResolutionConfig = &config.ConflictResolutionConfig{PrefixFormat: format}
	}
	return cfg
}

func toolNames(caps *AggregatedCapabilities) []string {
	names := make([]string, 0, len(caps.Tools))
	for _, tool := range caps.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestSignInTools_OptionOff(t *testing.T) {
	t.Parallel()

	be := signInBackends{
		tools:   map[string][]string{"gitlab": {"search"}},
		pending: map[string]string{"github": "github"},
	}
	got := aggregateSignIn(t, prefixCfg(""), be)

	assert.Nil(t, got.SignInNames)
	assert.Equal(t, []string{"gitlab_search"}, toolNames(got))
	assert.NotContains(t, got.RoutingTable.Tools, "github_sign_in")
	assert.Contains(t, got.Pending, "github")
}

func TestSignInTools_Names(t *testing.T) {
	t.Parallel()

	priorityCfg := &config.AggregationConfig{
		ConflictResolution: vmcp.ConflictStrategyPriority,
		ConflictResolutionConfig: &config.ConflictResolutionConfig{
			PriorityOrder: []string{"github"},
			PrefixFormat:  "pre-{workload}-",
		},
	}
	manualCfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}

	tests := []struct {
		name string
		cfg  *config.AggregationConfig
		opts []Option
		want string
	}{
		{name: "prefix default format", cfg: prefixCfg(""), opts: []Option{WithSignInTools(nil)}, want: "github_sign_in"},
		{name: "prefix custom format", cfg: prefixCfg("{workload}__"), opts: []Option{WithSignInTools(nil)}, want: "github__sign_in"},
		{name: "prefix fixed prefix", cfg: prefixCfg("corp_"), opts: []Option{WithSignInTools(nil)}, want: "corp_sign_in"},
		{name: "priority ignores prefix format", cfg: priorityCfg, opts: []Option{WithSignInTools(nil)}, want: "github_sign_in"},
		{name: "no strategy uses the backend ID suffix", cfg: nil, opts: []Option{WithSignInTools(nil)}, want: "github_sign_in"},
		{name: "manual", cfg: manualCfg, opts: []Option{WithSignInTools(nil)}, want: "github_sign_in"},
		{
			name: "embedder function",
			cfg:  prefixCfg(""),
			opts: []Option{WithSignInTools(func(id string) string { return "acme." + id + ".connect" })},
			want: "acme.github.connect",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, tt.cfg, signInBackends{pending: map[string]string{"github": "github"}}, tt.opts...)
			assert.Equal(t, map[string]string{"github": tt.want}, got.SignInNames)
			assert.Equal(t, []string{tt.want}, toolNames(got))
		})
	}
}

func TestSignInTools_ToolFields(t *testing.T) {
	t.Parallel()

	be := signInBackends{pending: map[string]string{"github": "github-idp"}}
	got := aggregateSignIn(t, prefixCfg(""), be, WithSignInTools(nil))

	require.Len(t, got.Tools, 1)
	tool := got.Tools[0]
	assert.Equal(t, "github_sign_in", tool.Name)
	assert.Equal(t, "github", tool.BackendID)
	assert.Equal(t, "The github server needs you to connect your account before its tools can be used. "+
		"Call this tool to connect it; after you connect, list tools again.", tool.Description)
	assert.Equal(t, "Connect github", tool.Title)
	assert.Equal(t, map[string]any{"type": "object", "additionalProperties": false}, tool.InputSchema)
	assert.Nil(t, tool.Annotations)
	assert.Nil(t, tool.OutputSchema)
	assert.Equal(t, &vmcp.SignInMarker{Server: "github", Provider: "github-idp"}, tool.SignIn)

	assert.NotContains(t, got.RoutingTable.Tools, "github_sign_in",
		"a composite step must not be able to route to the sign-in tool")
}

func TestSignInTools_ReservedNames(t *testing.T) {
	t.Parallel()

	cfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}

	tests := []struct {
		name string
		be   signInBackends
		want []string
		// wantMarker reports whether the listed github_sign_in tool carries a SignIn marker.
		wantMarker bool
	}{
		{
			name: "pending backend's name is reserved",
			be: signInBackends{
				tools:   map[string][]string{"other": {"github_sign_in", "search"}},
				pending: map[string]string{"github": "github"},
			},
			want:       []string{"github_sign_in", "search"},
			wantMarker: true,
		},
		{
			name: "connected backend's name is reserved",
			be: signInBackends{
				tools: map[string][]string{
					"github": {"search"},
					"other":  {"github_sign_in", "list"},
				},
			},
			want: []string{"list", "search"},
		},
		{
			name: "name of a backend that failed discovery is reserved",
			be: signInBackends{
				tools:   map[string][]string{"other": {"github_sign_in", "list"}},
				failing: []string{"github"},
			},
			want: []string{"list"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, cfg, tt.be, WithSignInTools(nil))

			assert.Equal(t, tt.want, toolNames(got))
			assert.NotContains(t, got.RoutingTable.Tools, "github_sign_in")
			for _, tool := range got.Tools {
				if tool.Name == "github_sign_in" {
					assert.Equal(t, tt.wantMarker, tool.SignIn != nil)
				}
			}
		})
	}
}

func TestSignInTools_Listing(t *testing.T) {
	t.Parallel()

	manualCfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}

	tests := []struct {
		name            string
		cfg             *config.AggregationConfig
		be              signInBackends
		wantSignInNames map[string]string
		wantTools       []string
		wantRouted      []string
		wantNotRouted   []string
	}{
		{
			name:            "two pending backends under manual",
			cfg:             manualCfg,
			be:              signInBackends{pending: map[string]string{"github": "github", "gitlab": "gitlab"}},
			wantSignInNames: map[string]string{"github": "github_sign_in", "gitlab": "gitlab_sign_in"},
			wantTools:       []string{"github_sign_in", "gitlab_sign_in"},
			wantNotRouted:   []string{"github_sign_in", "gitlab_sign_in"},
		},
		{
			name: "names cover connected and pending backends, only pending is listed",
			cfg:  prefixCfg(""),
			be: signInBackends{
				tools:   map[string][]string{"gitlab": {"search"}},
				pending: map[string]string{"github": "github"},
			},
			wantSignInNames: map[string]string{"github": "github_sign_in", "gitlab": "gitlab_sign_in"},
			wantTools:       []string{"github_sign_in", "gitlab_search"},
			wantRouted:      []string{"gitlab_search"},
			wantNotRouted:   []string{"github_sign_in", "gitlab_sign_in"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, tt.cfg, tt.be, WithSignInTools(nil))

			assert.Equal(t, tt.wantSignInNames, got.SignInNames)
			assert.Equal(t, tt.wantTools, toolNames(got))
			for _, name := range tt.wantRouted {
				assert.Contains(t, got.RoutingTable.Tools, name)
			}
			for _, name := range tt.wantNotRouted {
				assert.NotContains(t, got.RoutingTable.Tools, name)
			}
		})
	}
}

func TestSignInTools_SurviveToolFiltering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		cfg           *config.AggregationConfig
		wantConnected []string
	}{
		{
			name: "per-workload excludeAll",
			cfg: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				Tools:              []*config.WorkloadToolConfig{{Workload: "a", ExcludeAll: true}},
			},
			wantConnected: []string{"b_search"},
		},
		{
			name: "global excludeAllTools",
			cfg: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				ExcludeAllTools:    true,
			},
			wantConnected: nil,
		},
		{
			name: "default visibility deny with no config for the backend",
			cfg: &config.AggregationConfig{
				ConflictResolution:    vmcp.ConflictStrategyPrefix,
				DefaultToolVisibility: config.DefaultToolVisibilityDeny,
			},
			wantConnected: nil,
		},
		{
			name: "filter that does not name the sign-in tool",
			cfg: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				Tools:              []*config.WorkloadToolConfig{{Workload: "a", Filter: []string{"search"}}},
			},
			wantConnected: []string{"b_search"},
		},
		{
			name: "override renaming another tool to sign_in",
			cfg: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				Tools: []*config.WorkloadToolConfig{
					{Workload: "a", Overrides: map[string]*config.ToolOverride{"connect": {Name: "sign_in"}}},
				},
			},
			wantConnected: []string{"b_search"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			be := signInBackends{
				tools:   map[string][]string{"b": {"search"}},
				pending: map[string]string{"a": "idp"},
			}
			got := aggregateSignIn(t, tt.cfg, be, WithSignInTools(nil))

			names := toolNames(got)
			assert.Contains(t, names, "a_sign_in")
			assert.NotContains(t, got.RoutingTable.Tools, "a_sign_in")

			// Real tools of the connected backend are filtered as before; they stay
			// routable either way.
			var backendTools []string
			for _, n := range names {
				if n != "a_sign_in" {
					backendTools = append(backendTools, n)
				}
			}
			assert.Equal(t, tt.wantConnected, backendTools)
			assert.Contains(t, got.RoutingTable.Tools, "b_search")
		})
	}
}

// A connected backend's own tool that resolves to its reserved sign-in name is
// dropped, even when excludeAllTools is on and the connected backend
// contributes nothing else.
func TestSignInTools_ConnectedBackendOwnSignInToolDroppedWithExcludeAll(t *testing.T) {
	t.Parallel()

	cfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyPrefix, ExcludeAllTools: true}
	be := signInBackends{
		tools:   map[string][]string{"a": {"sign_in"}},
		pending: map[string]string{"b": "idp"},
	}
	got := aggregateSignIn(t, cfg, be, WithSignInTools(nil))

	assert.Equal(t, []string{"b_sign_in"}, toolNames(got))
	assert.NotContains(t, got.RoutingTable.Tools, "a_sign_in")
	assert.NotContains(t, got.RoutingTable.Tools, "b_sign_in")
	assert.Equal(t, map[string]string{"a": "a_sign_in", "b": "b_sign_in"}, got.SignInNames)
}

func TestSignInTools_ManualPipelineCarriesPending(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	client := mocks.NewMockBackendClient(ctrl)
	client.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
			if target.WorkloadID == "github" {
				return nil, authtypes.NewDelegatedAuthRequiredError("github", nil)
			}
			return newTestCapabilityList(withTools(newTestTool("search", target.WorkloadID))), nil
		}).AnyTimes()

	cfg := prefixCfg("")
	resolver, err := NewConflictResolver(cfg)
	require.NoError(t, err)
	agg := NewDefaultAggregator(client, resolver, cfg, nil, WithSignInTools(func(id string) string { return id + "_sign_in" }))

	backends := []vmcp.Backend{newTestBackend("github"), newTestBackend("gitlab")}
	ctx := context.Background()
	capabilities, err := agg.QueryAllCapabilities(ctx, backends)
	require.NoError(t, err)
	resolved, err := agg.ResolveConflicts(ctx, capabilities)
	require.NoError(t, err)
	merged, err := agg.MergeCapabilities(ctx, resolved, vmcp.NewImmutableRegistry(backends))
	require.NoError(t, err)

	assert.Contains(t, merged.Pending, "github")
	assert.NotContains(t, merged.Pending, "gitlab")
	assert.Contains(t, merged.SignInNames, "github")
}

func TestSignInTools_FailedDiscoveryBackendIsNamedNotPending(t *testing.T) {
	t.Parallel()

	be := signInBackends{
		tools:   map[string][]string{"gitlab": {"search"}},
		failing: []string{"github"},
	}
	got := aggregateSignIn(t, prefixCfg(""), be, WithSignInTools(nil))

	assert.Equal(t, map[string]string{"github": "github_sign_in", "gitlab": "gitlab_sign_in"}, got.SignInNames)
	assert.NotContains(t, got.Pending, "github")
	assert.Equal(t, []string{"gitlab_search"}, toolNames(got))
}

func TestSignInTools_SharedNameHasNoOwner(t *testing.T) {
	t.Parallel()

	shared := WithSignInTools(func(id string) string {
		if id == "d" {
			return "d_connect"
		}
		return "connect"
	})
	tests := []struct {
		name      string
		be        signInBackends
		wantNames map[string]string
		wantTools []string
	}{
		{
			name: "pending and connected backend share a name",
			be: signInBackends{
				tools:   map[string][]string{"a": {"search"}},
				pending: map[string]string{"b": "idp"},
			},
			wantTools: []string{"a_search"},
		},
		{
			name:      "several pending backends share a name",
			be:        signInBackends{pending: map[string]string{"c": "idp", "b": "idp"}},
			wantTools: []string{},
		},
		{
			name:      "a backend with its own name keeps its sign-in tool",
			be:        signInBackends{pending: map[string]string{"c": "idp", "b": "idp", "d": "idp"}},
			wantNames: map[string]string{"d": "d_connect"},
			wantTools: []string{"d_connect"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, prefixCfg(""), tt.be, shared)

			wantNames := tt.wantNames
			if wantNames == nil {
				wantNames = map[string]string{}
			}
			assert.Equal(t, wantNames, got.SignInNames)
			assert.ElementsMatch(t, tt.wantTools, toolNames(got))
		})
	}
}

func TestSignInTools_SharedNameStaysReserved(t *testing.T) {
	t.Parallel()

	be := signInBackends{
		tools:   map[string][]string{"a": {"search"}, "b": {"x"}},
		pending: map[string]string{"c": "idp"},
	}
	// "a" and "b" share the name "a_search", which is also a real tool name of a.
	got := aggregateSignIn(t, prefixCfg(""), be,
		WithSignInTools(func(id string) string {
			if id == "c" {
				return "c_sign_in"
			}
			return "a_search"
		}))

	assert.Equal(t, map[string]string{"c": "c_sign_in"}, got.SignInNames)
	assert.ElementsMatch(t, []string{"b_x", "c_sign_in"}, toolNames(got))
}

func TestSignInTools_InvalidNameIsSkipped(t *testing.T) {
	t.Parallel()

	for _, invalid := range []string{"", "has space", strings.Repeat("x", 129)} {
		t.Run(fmt.Sprintf("%.12q", invalid), func(t *testing.T) {
			t.Parallel()
			be := signInBackends{
				tools:   map[string][]string{"a": {"search"}},
				pending: map[string]string{"b": "idp"},
			}
			got := aggregateSignIn(t, prefixCfg(""), be, WithSignInTools(func(id string) string {
				if id == "b" {
					return invalid
				}
				return id + "_sign_in"
			}))

			assert.Equal(t, map[string]string{"a": "a_sign_in"}, got.SignInNames)
			assert.Equal(t, []string{"a_search"}, toolNames(got))
		})
	}
}

// nilToolsResolver resolves every tool conflict to a nil map.
type nilToolsResolver struct{}

func (nilToolsResolver) ResolveToolConflicts(context.Context, map[string][]vmcp.Tool) (map[string]*ResolvedTool, error) {
	return nil, nil
}

func TestSignInTools_ResolverReturningNilMap(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	client := mocks.NewMockBackendClient(ctrl)
	client.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).Return(
		nil, authtypes.NewDelegatedAuthRequiredError("idp", nil)).AnyTimes()

	agg := NewDefaultAggregator(client, nilToolsResolver{}, prefixCfg(""), nil, WithSignInTools(nil))
	var got *AggregatedCapabilities
	require.NotPanics(t, func() {
		var err error
		got, err = agg.AggregateCapabilities(context.Background(), []vmcp.Backend{newTestBackend("github")})
		require.NoError(t, err)
	})

	assert.Equal(t, []string{"github_sign_in"}, toolNames(got))
}

func TestWithSignInTools_NilNameBindsToEachAggregator(t *testing.T) {
	t.Parallel()

	opt := WithSignInTools(nil)
	be := signInBackends{pending: map[string]string{"github": "idp"}}

	first := aggregateSignIn(t, prefixCfg("{workload}__"), be, opt)
	second := aggregateSignIn(t, prefixCfg("corp-{workload}."), be, opt)

	assert.Equal(t, map[string]string{"github": "github__sign_in"}, first.SignInNames)
	assert.Equal(t, map[string]string{"github": "corp-github.sign_in"}, second.SignInNames)
}
