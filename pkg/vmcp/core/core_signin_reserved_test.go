// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
)

const githubPermit = `permit(principal, action in [Action::"call_tool", Action::"read_tool"], resource in Backend::"github");`

// TestSignInAnswers_AuthorizedWithTheirBackend runs the real Cedar authorizer:
// a policy scoped to Backend::"github" must permit the sign-in answers about
// github that are not advertised tools, in CallTool and CheckToolCall alike.
func TestSignInAnswers_AuthorizedWithTheirBackend(t *testing.T) {
	t.Parallel()

	pending := authtypes.NewDelegatedAuthRequiredError("gh", nil)
	githubTarget := &vmcp.BackendTarget{WorkloadID: "github", BaseURL: "http://github:8080"}
	connectedView := func() *aggregator.AggregatedCapabilities {
		return &aggregator.AggregatedCapabilities{
			Tools:        []vmcp.Tool{{Name: "github_list", BackendID: "github"}},
			RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"github_list": githubTarget}},
			SignInNames:  map[string]string{"github": "github_sign_in"},
		}
	}
	pendingView := func() *aggregator.AggregatedCapabilities {
		return &aggregator.AggregatedCapabilities{
			Tools: []vmcp.Tool{{
				Name: "github_sign_in", BackendID: "github",
				SignIn: &vmcp.SignInMarker{Server: "github", Provider: "gh"},
			}},
			RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{}},
			SignInNames:  map[string]string{"github": "github_sign_in"},
			Pending:      map[string]*authtypes.DelegatedAuthRequiredError{"github": pending},
		}
	}

	tests := []struct {
		name     string
		view     func() *aggregator.AggregatedCapabilities
		identity *auth.Identity
		tool     string
		policy   string
		wantErr  error
		wantText string
	}{
		{
			name: "sign-in name of a connected backend", view: connectedView, identity: cedarIdentity(),
			tool: "github_sign_in", policy: githubPermit,
			wantText: "No sign-in is pending for github.",
		},
		{
			name: "call-bound token for a pending backend", view: pendingView,
			identity: callBoundIdentity("github", "github_create_issue", nil),
			tool:     "github_create_issue", policy: githubPermit, wantErr: pending,
		},
		{
			name: "sign-in name of a connected backend, policy for another backend", view: connectedView,
			identity: cedarIdentity(), tool: "github_sign_in",
			policy:  `permit(principal, action in [Action::"call_tool", Action::"read_tool"], resource in Backend::"slack");`,
			wantErr: vmcp.ErrAuthorizationFailed,
		},
		{
			name: "call-bound token for a pending backend, policy for another backend", view: pendingView,
			identity: callBoundIdentity("github", "github_create_issue", nil), tool: "github_create_issue",
			policy:  `permit(principal, action in [Action::"call_tool", Action::"read_tool"], resource in Backend::"slack");`,
			wantErr: vmcp.ErrAuthorizationFailed,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			m.reg.EXPECT().List(gomock.Any()).Return(nil).AnyTimes()
			m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(tc.view(), nil).AnyTimes()
			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			c.(*coreVMCP).admission = cedarAdmissionWith(t, tc.policy)

			result, callErr := c.CallTool(context.Background(), tc.identity, tc.tool, nil, nil)
			checkErr := c.CheckToolCall(context.Background(), tc.identity, tc.tool, nil)

			switch {
			case errors.Is(tc.wantErr, vmcp.ErrAuthorizationFailed):
				require.ErrorIs(t, callErr, vmcp.ErrAuthorizationFailed)
				require.ErrorIs(t, checkErr, vmcp.ErrAuthorizationFailed)
			case tc.wantErr != nil:
				var got *authtypes.DelegatedAuthRequiredError
				require.ErrorAs(t, callErr, &got)
				assert.Same(t, pending, got)
				require.NoError(t, checkErr)
			default:
				require.NoError(t, callErr)
				require.Len(t, result.Content, 1)
				assert.Contains(t, result.Content[0].Text, tc.wantText)
				require.NoError(t, checkErr)
			}
		})
	}
}

// reservedNameCore builds a core over the real default aggregator with sign-in
// tools on: backend x fails discovery, backend y offers yTools.
func reservedNameCore(
	t *testing.T, workflows map[string]*composer.WorkflowDefinition, yTools ...string,
) (VMCP, *coreMocks) {
	t.Helper()
	cfg, m := baseConfig(t)
	cfg.Aggregator = aggregator.NewDefaultAggregator(m.client, nil, nil, nil, aggregator.WithSignInTools(nil))
	cfg.WorkflowDefs = workflows
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{
		{ID: "x", HealthStatus: vmcp.BackendHealthy}, {ID: "y", HealthStatus: vmcp.BackendHealthy},
	}).AnyTimes()
	m.client.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
			if target.WorkloadID == "x" {
				return nil, errors.New("backend down")
			}
			list := &vmcp.CapabilityList{}
			for _, name := range yTools {
				list.Tools = append(list.Tools, vmcp.Tool{Name: name, BackendID: "y"})
			}
			return list, nil
		}).AnyTimes()
	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c, m
}

// TestReservedSignInName_NeverRouted: the sign-in name of a backend that failed
// discovery is not listed and not executed for another backend's tool or a
// composite carrying that name; the call is not found and no backend is called.
func TestReservedSignInName_NeverRouted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		workflows map[string]*composer.WorkflowDefinition
		yTools    []string
	}{
		{name: "another backend's tool", yTools: []string{"x_sign_in", "y_tool"}},
		{
			name:   "a composite",
			yTools: []string{"y_tool"},
			workflows: map[string]*composer.WorkflowDefinition{
				"x_sign_in": {Name: "x_sign_in", Steps: []composer.WorkflowStep{
					{ID: "s1", Type: composer.StepTypeTool, Tool: "y_tool"}}},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, _ := reservedNameCore(t, tc.workflows, tc.yTools...)

			tools, err := c.ListTools(context.Background(), nil)
			require.NoError(t, err)
			for _, tool := range tools {
				assert.NotEqual(t, "x_sign_in", tool.Name)
			}
			assert.Contains(t, toolNames(tools), "y_tool")

			// No CallTool expectation on the backend client: a call to it fails the test.
			_, err = c.CallTool(context.Background(), nil, "x_sign_in", nil, nil)
			require.ErrorIs(t, err, vmcp.ErrNotFound)
		})
	}
}

// TestCompositeStepOnSignInTool: a composite whose step names a sign-in tool is
// not accessible, because the sign-in tool is not in the routing table.
func TestCompositeStepOnSignInTool(t *testing.T) {
	t.Parallel()

	cfg, m := baseConfig(t)
	cfg.Aggregator = aggregator.NewDefaultAggregator(m.client, nil, nil, nil, aggregator.WithSignInTools(nil))
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "x_sign_in"}}},
	}
	m.reg.EXPECT().List(gomock.Any()).Return([]vmcp.Backend{{ID: "x", HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.client.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).
		Return(nil, authtypes.NewDelegatedAuthRequiredError("gh", nil)).AnyTimes()
	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	tools, err := c.ListTools(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"x_sign_in"}, toolNames(tools), "the sign-in tool is listed, the workflow is not")

	_, err = c.CallTool(context.Background(), nil, "wf", nil, nil)
	require.ErrorIs(t, err, vmcp.ErrNotFound)
}
