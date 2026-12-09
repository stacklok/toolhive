// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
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

// recordingAnswerer is a ConnectAnswerer that records its calls.
type recordingAnswerer struct {
	calls  []vmcp.ConnectRequest
	answer *vmcp.URLElicitationRequiredError
	err    error
}

func (r *recordingAnswerer) answerer(_ context.Context, req vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
	r.calls = append(r.calls, req)
	return r.answer, r.err
}

func testConnectAnswer(t *testing.T) *vmcp.URLElicitationRequiredError {
	t.Helper()
	elicitation, err := vmcp.NewURLElicitation("connect-gh", "https://connect.example.com/gh", "Connect gh")
	require.NoError(t, err)
	answer, err := vmcp.NewURLElicitationRequiredError(elicitation)
	require.NoError(t, err)
	return answer
}

func TestCallTool_ConnectAnswerer(t *testing.T) {
	t.Parallel()

	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "alice"}}
	authReq := authtypes.NewDelegatedAuthRequiredError("gh", nil)
	existingAnswer := testConnectAnswer(t)

	tests := []struct {
		name string
		// tool is the called tool; backendErr is what the fake backend client
		// returns for it (unused for the sign-in tool).
		tool       string
		backendErr error
		withAnswer bool
		answerErr  error
		noAnswerer bool
		invalid    bool
		wantBack   string
		wantCalls  int
		// wantAnswer: the answer is returned unchanged; otherwise the original
		// error (or the backend error) is.
		wantAnswer bool
	}{
		{name: "sign-in tool, answer", tool: "github_sign_in", withAnswer: true,
			wantBack: "github", wantCalls: 1, wantAnswer: true},
		{name: "sign-in tool, nil answer", tool: "github_sign_in",
			wantBack: "github", wantCalls: 1},
		{name: "sign-in tool, answerer error", tool: "github_sign_in", answerErr: errors.New("boom"),
			wantBack: "github", wantCalls: 1},
		{name: "sign-in tool, answer without elicitations", tool: "github_sign_in", invalid: true,
			wantBack: "github", wantCalls: 1},
		{name: "real tool, answer without elicitations", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authReq), invalid: true,
			wantBack: "slack", wantCalls: 1},
		{name: "sign-in tool, no answerer", tool: "github_sign_in", noAnswerer: true},
		{name: "real tool, wrapped error, answer", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authReq), withAnswer: true,
			wantBack: "slack", wantCalls: 1, wantAnswer: true},
		{name: "real tool, nil answer", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authReq),
			wantBack:   "slack", wantCalls: 1},
		{name: "real tool, answerer error", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authReq), answerErr: errors.New("boom"),
			wantBack: "slack", wantCalls: 1},
		{name: "real tool, no answerer", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authReq), noAnswerer: true},
		{name: "real tool, denial outranks delegated error", tool: "slack_post",
			backendErr: errors.Join(authReq, vmcp.ErrAuthorizationFailed), withAnswer: true},
		{name: "real tool, url elicitation outranks delegated error", tool: "slack_post",
			backendErr: errors.Join(authReq, existingAnswer), withAnswer: true},
		{name: "real tool, credential unavailable", tool: "slack_post",
			backendErr: fmt.Errorf("backend call: %w", authtypes.ErrDelegatedCredentialUnavailable), withAnswer: true},
		{name: "real tool, other error", tool: "slack_post",
			backendErr: errors.New("backend down"), withAnswer: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, m := baseConfig(t)
			agg, pending := signInView(true)
			m.reg.EXPECT().List(gomock.Any()).Return(nil).AnyTimes()
			m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(agg, nil).AnyTimes()
			if tc.tool != "github_sign_in" {
				m.client.EXPECT().
					CallTool(gomock.Any(), gomock.Any(), tc.tool, gomock.Any(), gomock.Any(), gomock.Any()).
					Return(nil, tc.backendErr)
			}

			rec := &recordingAnswerer{err: tc.answerErr}
			var answer *vmcp.URLElicitationRequiredError
			if tc.withAnswer {
				answer = testConnectAnswer(t)
				rec.answer = answer
			}
			if tc.invalid {
				rec.answer = &vmcp.URLElicitationRequiredError{}
			}
			if !tc.noAnswerer {
				cfg.ConnectAnswerer = rec.answerer
			}

			c, err := New(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })

			result, err := c.CallTool(context.Background(), identity, tc.tool, nil, nil)
			require.Error(t, err)
			assert.Nil(t, result)

			require.Len(t, rec.calls, tc.wantCalls)
			if tc.wantCalls > 0 {
				want := vmcp.ConnectRequest{Identity: identity, Provider: "gh", BackendID: tc.wantBack, ToolName: tc.tool}
				assert.Equal(t, want, rec.calls[0])
				assert.Same(t, identity, rec.calls[0].Identity)
			}

			switch {
			case tc.wantAnswer:
				var got *vmcp.URLElicitationRequiredError
				require.ErrorAs(t, err, &got)
				assert.Same(t, answer, got)
				assert.Same(t, error(answer), err, "the answer is returned unchanged")
				assert.NotErrorIs(t, err, vmcp.ErrNotFound)
			case tc.tool == "github_sign_in":
				var got *authtypes.DelegatedAuthRequiredError
				require.ErrorAs(t, err, &got)
				assert.Same(t, pending, got)
			default:
				assert.Same(t, tc.backendErr, err, "the backend error is returned as it is")
			}
		})
	}
}

func TestCallTool_ConnectAnswerer_RealToolKeepsDelegatedError(t *testing.T) {
	t.Parallel()
	authReq := authtypes.NewDelegatedAuthRequiredError("gh", nil)
	wrapped := fmt.Errorf("backend call: %w", authReq)

	cfg, m := baseConfig(t)
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("tool_a")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"tool_a": backendTarget()}},
	})
	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), "tool_a", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil, wrapped)
	rec := &recordingAnswerer{}
	cfg.ConnectAnswerer = rec.answerer

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.CallTool(context.Background(), nil, "tool_a", nil, nil)
	var got *authtypes.DelegatedAuthRequiredError
	require.ErrorAs(t, err, &got)
	assert.Same(t, authReq, got)
	require.Len(t, rec.calls, 1)
	assert.Equal(t, testBackendID, rec.calls[0].BackendID)
	assert.Nil(t, rec.calls[0].Identity)
}

func TestCallTool_ConnectAnswerer_CompositeNotConverted(t *testing.T) {
	t.Parallel()
	authReq := authtypes.NewDelegatedAuthRequiredError("gh", nil)

	cfg, m := baseConfig(t)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {Name: "wf", Steps: []composer.WorkflowStep{{ID: "s1", Type: composer.StepTypeTool, Tool: "be1.echo"}}},
	}
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("be1.echo")},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"be1.echo": backendTarget()}},
	})
	m.client.EXPECT().
		CallTool(gomock.Any(), gomock.Any(), "be1.echo", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil, authReq)
	rec := &recordingAnswerer{answer: testConnectAnswer(t)}
	cfg.ConnectAnswerer = rec.answerer

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.CallTool(context.Background(), nil, "wf", nil, nil)
	require.Error(t, err)
	var answer *vmcp.URLElicitationRequiredError
	assert.False(t, errors.As(err, &answer), "a composite step's error is not converted")
	var got *authtypes.DelegatedAuthRequiredError
	require.ErrorAs(t, err, &got)
	assert.Same(t, authReq, got)
	assert.Empty(t, rec.calls)
}
