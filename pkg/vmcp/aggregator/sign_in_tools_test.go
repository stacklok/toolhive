// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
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
}

func (b signInBackends) list() []vmcp.Backend {
	ids := map[string]struct{}{}
	for id := range b.tools {
		ids[id] = struct{}{}
	}
	for id := range b.pending {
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

func TestSignInTools_NoStrategyUsesBackendIDSuffix(t *testing.T) {
	t.Parallel()

	got := aggregateSignIn(t, nil, signInBackends{pending: map[string]string{"github": "github"}}, WithSignInTools(nil))
	assert.Equal(t, map[string]string{"github": "github_sign_in"}, got.SignInNames)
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
		"Call this tool to get the sign-in link; after you connect, list tools again.", tool.Description)
	assert.Equal(t, map[string]any{"type": "object", "additionalProperties": false}, tool.InputSchema)
	assert.Nil(t, tool.Annotations)
	assert.Nil(t, tool.OutputSchema)
	assert.Equal(t, &vmcp.SignInMarker{Server: "github", Provider: "github-idp"}, tool.SignIn)

	target, ok := got.RoutingTable.Tools["github_sign_in"]
	require.True(t, ok)
	assert.Equal(t, "github", target.WorkloadID)
	assert.Equal(t, "sign_in", target.OriginalCapabilityName)
}

func TestSignInTools_TwoPendingBackendsUnderManual(t *testing.T) {
	t.Parallel()

	cfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}
	be := signInBackends{pending: map[string]string{"github": "github", "gitlab": "gitlab"}}
	got := aggregateSignIn(t, cfg, be, WithSignInTools(nil))

	assert.Equal(t, []string{"github_sign_in", "gitlab_sign_in"}, toolNames(got))
	assert.Contains(t, got.RoutingTable.Tools, "github_sign_in")
	assert.Contains(t, got.RoutingTable.Tools, "gitlab_sign_in")
}

func TestSignInTools_ReservedNames(t *testing.T) {
	t.Parallel()

	cfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}

	tests := []struct {
		name string
		be   signInBackends
		want []string
	}{
		{
			name: "pending backend's name is reserved",
			be: signInBackends{
				tools:   map[string][]string{"other": {"github_sign_in", "search"}},
				pending: map[string]string{"github": "github"},
			},
			want: []string{"github_sign_in", "search"},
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, cfg, tt.be, WithSignInTools(nil))

			assert.Equal(t, tt.want, toolNames(got))
			if _, pending := tt.be.pending["github"]; pending {
				require.NotNil(t, got.RoutingTable.Tools["github_sign_in"])
				assert.Equal(t, "github", got.RoutingTable.Tools["github_sign_in"].WorkloadID)
				for _, tool := range got.Tools {
					if tool.Name == "github_sign_in" {
						assert.NotNil(t, tool.SignIn)
					}
				}
			} else {
				assert.NotContains(t, got.RoutingTable.Tools, "github_sign_in")
			}
		})
	}
}

func TestSignInTools_NamesCoverConnectedAndPending(t *testing.T) {
	t.Parallel()

	be := signInBackends{
		tools:   map[string][]string{"gitlab": {"search"}},
		pending: map[string]string{"github": "github"},
	}
	got := aggregateSignIn(t, prefixCfg(""), be, WithSignInTools(nil))

	assert.Equal(t, map[string]string{"github": "github_sign_in", "gitlab": "gitlab_sign_in"}, got.SignInNames)
	assert.Equal(t, []string{"github_sign_in", "gitlab_search"}, toolNames(got))
	assert.NotContains(t, got.RoutingTable.Tools, "gitlab_sign_in")
}
