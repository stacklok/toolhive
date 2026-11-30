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
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// signInAdmission admits everything except the read of hidden tools and the
// call of denied names.
type signInAdmission struct {
	allowAllAdmission
	hidden map[string]bool
	denied map[string]bool
}

func (a signInAdmission) FilterTools(_ context.Context, _ *auth.Identity, tools []vmcp.Tool) ([]vmcp.Tool, error) {
	out := make([]vmcp.Tool, 0, len(tools))
	for _, tool := range tools {
		if !a.hidden[tool.Name] {
			out = append(out, tool)
		}
	}
	return out, nil
}

func (a signInAdmission) AllowToolCall(_ context.Context, _ *auth.Identity, tool *vmcp.Tool, _ map[string]any) (bool, error) {
	return !a.denied[tool.Name], nil
}

// signInView is a view in which github waits for its user to connect the
// "gh" provider, so its only tool is its sign-in tool, while slack and jira
// are connected.
func signInView(signInTools bool) (*aggregator.AggregatedCapabilities, *authtypes.DelegatedAuthRequiredError) {
	pending := authtypes.NewDelegatedAuthRequiredError("gh", nil)
	target := func(id string) *vmcp.BackendTarget {
		return &vmcp.BackendTarget{WorkloadID: id, BaseURL: "http://" + id + ":8080"}
	}
	agg := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{
			{Name: "slack_post", BackendID: "slack"},
			{Name: "jira_search", BackendID: "jira"},
		},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"slack_post": target("slack"), "jira_search": target("jira"),
		}},
		Pending: map[string]*authtypes.DelegatedAuthRequiredError{"github": pending},
	}
	if signInTools {
		agg.Tools = append(agg.Tools, vmcp.Tool{
			Name: "github_sign_in", BackendID: "github",
			SignIn: &vmcp.SignInMarker{Server: "github", Provider: "gh"},
		})
		agg.RoutingTable.Tools["github_sign_in"] = target("github")
		agg.SignInNames = map[string]string{
			"github": "github_sign_in", "slack": "slack_sign_in", "jira": "jira_sign_in",
		}
	}
	return agg, pending
}

func TestCallTool_SignIn(t *testing.T) {
	t.Parallel()

	type outcome int
	const (
		delegated outcome = iota
		noSignInPending
		notFound
		denied
		backendCalled
	)
	plain := (*auth.Identity)(nil)
	tests := []struct {
		name        string
		signInTools bool
		identity    *auth.Identity
		tool        string
		hidden      []string
		denied      []string
		want        outcome
		// answeredBy, for an unadvertised name, is the backend LookupTool's
		// UnadvertisedCallError names, or "" for a plain ErrNotFound.
		answeredBy string
		advertised bool
	}{
		// The sign-in tool of a pending backend.
		{name: "sign-in tool", signInTools: true, identity: plain, tool: "github_sign_in",
			want: delegated, advertised: true},
		{name: "sign-in tool, call-bound to its server", signInTools: true,
			identity: callBoundIdentity("github", "github_sign_in", nil), tool: "github_sign_in",
			want: delegated, advertised: true},
		{name: "sign-in tool, call-bound to another server", signInTools: true,
			identity: callBoundIdentity("slack", "github_sign_in", nil), tool: "github_sign_in",
			want: denied, advertised: true},
		{name: "sign-in tool, call denied", signInTools: true, identity: plain, tool: "github_sign_in",
			denied: []string{"github_sign_in"}, want: denied},

		// The sign-in name of a backend that is not pending.
		{name: "sign-in name of a connected backend", signInTools: true, identity: plain,
			tool: "slack_sign_in", want: noSignInPending, answeredBy: "slack"},
		{name: "sign-in name of a connected backend, call-bound to it", signInTools: true,
			identity: callBoundIdentity("slack", "slack_sign_in", nil), tool: "slack_sign_in",
			want: noSignInPending, answeredBy: "slack"},
		{name: "sign-in name of a connected backend, call-bound to another", signInTools: true,
			identity: callBoundIdentity("jira", "slack_sign_in", nil), tool: "slack_sign_in", want: notFound},
		{name: "sign-in name of a backend not admitted", signInTools: true, identity: plain,
			tool: "slack_sign_in", hidden: []string{"slack_post"}, want: notFound},
		{name: "sign-in name, call denied", signInTools: true, identity: plain, tool: "slack_sign_in",
			denied: []string{"slack_sign_in"}, want: denied},
		{name: "unknown name", signInTools: true, identity: plain, tool: "nope_sign_in", want: notFound},

		// A real tool name of a pending backend.
		{name: "call-bound to a pending server", signInTools: true,
			identity: callBoundIdentity("github", "github_create_issue", nil), tool: "github_create_issue",
			want: delegated, answeredBy: "github"},
		{name: "call-bound to a server that is not pending", signInTools: true,
			identity: callBoundIdentity("slack", "slack_missing", nil), tool: "slack_missing", want: notFound},
		{name: "list-call token on a pending server", signInTools: true,
			identity: callBoundIdentity("github", "", []any{listDetails("github")}),
			tool:     "github_create_issue", want: notFound},
		{name: "list-call token on a connected server, sign-in name", signInTools: true,
			identity: callBoundIdentity("slack", "", []any{listDetails("slack")}),
			tool:     "slack_sign_in", want: notFound},
		{name: "plain call to a pending server's tool", signInTools: true, identity: plain,
			tool: "github_create_issue", want: notFound},
		{name: "call-bound to a pending server not admitted", signInTools: true,
			identity: callBoundIdentity("github", "github_create_issue", nil), tool: "github_create_issue",
			hidden: []string{"github_sign_in"}, want: notFound},
		{name: "call-bound to a pending server, call denied", signInTools: true,
			identity: callBoundIdentity("github", "github_create_issue", nil), tool: "github_create_issue",
			denied: []string{"github_create_issue"}, want: denied},

		{name: "connected backend's tool", signInTools: true, identity: plain, tool: "slack_post",
			want: backendCalled, advertised: true},

		// Sign-in tools disabled: as before.
		{name: "off: sign-in name", identity: plain, tool: "slack_sign_in", want: notFound},
		{name: "off: call-bound to a pending server",
			identity: callBoundIdentity("github", "github_create_issue", nil), tool: "github_create_issue",
			want: notFound},
		{name: "off: connected backend's tool", identity: plain, tool: "slack_post",
			want: backendCalled, advertised: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			agg, pending := signInView(tc.signInTools)
			m.reg.EXPECT().List(gomock.Any()).Return(nil).AnyTimes()
			m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil).AnyTimes()
			backendCalls := 0
			if tc.want == backendCalled {
				backendCalls = 1
			}
			m.client.EXPECT().
				CallTool(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
				Return(&vmcp.ToolCallResult{}, nil).Times(backendCalls)

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			c.(*coreVMCP).admission = signInAdmission{hidden: toSet(tc.hidden), denied: toSet(tc.denied)}

			result, err := c.CallTool(context.Background(), tc.identity, tc.tool, nil, nil)
			switch tc.want {
			case delegated:
				var got *authtypes.DelegatedAuthRequiredError
				require.ErrorAs(t, err, &got)
				assert.Same(t, pending, got, "the backend's delegated error is returned as it is")
			case noSignInPending:
				require.NoError(t, err)
				assert.Equal(t, "slack", result.BackendID)
				assert.False(t, result.IsError)
				require.Len(t, result.Content, 1)
				assert.Equal(t, "No sign-in is pending for slack. List tools again to use its tools; "+
					"a client that does not show them must reconnect.", result.Content[0].Text)
			case notFound:
				require.ErrorIs(t, err, vmcp.ErrNotFound)
			case denied:
				require.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)
				assert.NotErrorIs(t, err, vmcp.ErrNotFound)
			case backendCalled:
				require.NoError(t, err)
			}

			if tc.advertised || tc.want == denied {
				return
			}
			// LookupTool decides with the same function, so the call-binding
			// middleware admits exactly the unadvertised calls answered above.
			_, err = c.LookupTool(context.Background(), tc.identity, tc.tool)
			require.ErrorIs(t, err, vmcp.ErrNotFound)
			answered, ok := errors.AsType[*UnadvertisedCallError](err)
			if tc.answeredBy == "" {
				assert.False(t, ok, "LookupTool must not report an answer CallTool does not give")
				return
			}
			require.True(t, ok, "LookupTool must report the answer CallTool gives")
			assert.Equal(t, tc.answeredBy, answered.BackendID)
		})
	}
}

func listDetails(server string) map[string]any {
	return map[string]any{"type": toolcalldetails.Type, "server": server, "method": "tools/list"}
}

func toSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}
