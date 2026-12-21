// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"fmt"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
)

// TestCallTool_CompositeArgumentsAuthorizedAsRun verifies that a composite tool
// call is authorized on the arguments its workflow runs with: an omitted or
// null parameter is authorized against its declared default, a JSON string
// sent for a non-string parameter is decoded before the policy sees it, and an
// argument that still has the wrong JSON type is refused after admission.
// CheckToolCall must decide like CallTool's admission.
func TestCallTool_CompositeArgumentsAuthorizedAsRun(t *testing.T) {
	t.Parallel()

	// Every call is permitted except a non-dry run, or a ratio above 2.
	policies := []string{
		`permit(principal, action == Action::"call_tool", resource);`,
		`forbid(principal, action == Action::"call_tool", resource == Tool::"wf")
			when { context has arg_dry_run && context.arg_dry_run == false };`,
		`forbid(principal, action == Action::"call_tool", resource == Tool::"wf")
			when { context has arg_ratio && context.arg_ratio.greaterThan(decimal("2.0")) };`,
	}

	params := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"dry_run": map[string]any{"type": "boolean", "default": false},
			// A Go int, as configuration loading yields: it must reach the step
			// as 1000000, not 1e+06.
			"limit": map[string]any{"type": "integer", "default": 1000000},
			"ratio": map[string]any{"type": "number"},
			"note":  map[string]any{"type": "string"},
			"meta":  map[string]any{"type": "object"},
			"tags":  map[string]any{"type": "array"},
		},
	}

	tests := []compositeArgsCase{
		// Denied: the policy decides on the value the workflow would use.
		{name: "omitted parameter is authorized against its default", args: map[string]any{}, wantCheckDenied: true},
		{name: "nil arguments are authorized against the defaults", args: nil, wantCheckDenied: true},
		{name: "explicit value matching the forbid is denied", args: map[string]any{"dry_run": false}, wantCheckDenied: true},
		{name: "null is authorized against the default", args: map[string]any{"dry_run": nil}, wantCheckDenied: true},
		{name: "string boolean is decoded before the policy", args: map[string]any{"dry_run": "false"}, wantCheckDenied: true},
		{
			name:            "string number is decoded before the policy",
			args:            map[string]any{"dry_run": true, "ratio": "2.5"},
			wantCheckDenied: true,
		},

		// Refused after admission: the type is still wrong once prepared.
		{name: "number for a boolean is refused", args: map[string]any{"dry_run": float64(0)}, wantInvalid: true},
		{name: "fractional number for an integer is refused", args: map[string]any{"dry_run": true, "limit": 2.5}, wantInvalid: true},
		{
			name:        "string holding a fraction for an integer is refused",
			args:        map[string]any{"dry_run": true, "limit": "2.5"},
			wantInvalid: true,
		},
		{name: "non-JSON string for an integer is refused", args: map[string]any{"dry_run": true, "limit": "ten"}, wantInvalid: true},
		{name: "number for a string is refused", args: map[string]any{"dry_run": true, "note": float64(123)}, wantInvalid: true},

		// Runs, with the arguments that were authorized.
		{
			name:     "allowed call runs with the default for an omitted parameter",
			args:     map[string]any{"dry_run": true},
			wantStep: map[string]string{"limit": "1000000"},
		},
		{
			name:     "null runs with the default",
			args:     map[string]any{"dry_run": true, "limit": nil},
			wantStep: map[string]string{"limit": "1000000"},
		},
		{name: "string boolean runs", args: map[string]any{"dry_run": "true"}, wantStep: map[string]string{"limit": "1000000"}},
		{
			name:     "integer sent as a JSON number runs",
			args:     map[string]any{"dry_run": true, "limit": float64(5), "note": "hi"},
			wantStep: map[string]string{"limit": "5", "note": "hi"},
		},
		{
			name:     "integral number with a fraction part of zero is an integer",
			args:     map[string]any{"dry_run": true, "limit": 7.0},
			wantStep: map[string]string{"limit": "7"},
		},
		{
			name:     "string integer runs",
			args:     map[string]any{"dry_run": true, "limit": "3"},
			wantStep: map[string]string{"limit": "3"},
		},
		{
			name:     "string number runs",
			args:     map[string]any{"dry_run": true, "ratio": "1.5"},
			wantStep: map[string]string{"ratio": "1.5"},
		},
		{
			name:     "object and array sent as JSON strings run",
			args:     map[string]any{"dry_run": true, "meta": `{"a":1}`, "tags": `["x"]`},
			wantStep: map[string]string{"meta": `{"a":1}`, "tags": `["x"]`},
		},
		{
			name:     "null for an optional parameter without a default runs",
			args:     map[string]any{"dry_run": true, "note": nil},
			wantStep: map[string]string{"limit": "1000000"},
		},
	}

	stepArgs := map[string]any{
		"limit": "{{.params.limit}}",
		"ratio": "{{.params.ratio}}",
		"note":  "{{.params.note}}",
		"meta":  "{{json .params.meta}}",
		"tags":  "{{json .params.tags}}",
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runCompositeArgsCase(t, policies, params, stepArgs, tc)
		})
	}
}

// TestCallTool_CompositeDefaultsAuthorizedAsDecimals verifies that a numeric
// default loaded from YAML, a Go int or uint64, reaches the policy as the
// decimal a client's number becomes, so decimal comparisons apply to it, while
// the workflow still renders the integer. It also verifies that "null" sent for
// a nullable parameter is authorized against the default the workflow uses, and
// that a null replaced by a default is not type-checked.
func TestCallTool_CompositeDefaultsAuthorizedAsDecimals(t *testing.T) {
	t.Parallel()

	policies := []string{
		`permit(principal, action == Action::"call_tool", resource);`,
		`forbid(principal, action == Action::"call_tool", resource == Tool::"wf")
			when { context has arg_amount && context.arg_amount == decimal("500.0") };`,
		`forbid(principal, action == Action::"call_tool", resource == Tool::"wf")
			when { context has arg_limit && context.arg_limit.greaterThan(decimal("100.0")) };`,
	}
	params := func(amount, limit any) map[string]any {
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"amount": map[string]any{"type": []any{"integer", "null"}, "default": amount},
				"limit":  map[string]any{"type": "integer", "default": limit},
				// A default whose type does not match: never type-checked.
				"label": map[string]any{"type": "string", "default": 5},
			},
		}
	}
	stepArgs := map[string]any{"amount": "{{.params.amount}}", "limit": "{{.params.limit}}"}

	tests := []struct {
		amount, limit any
		tc            compositeArgsCase
	}{
		{amount: 7, limit: 50, tc: compositeArgsCase{
			name:     "safe int defaults run and render as integers",
			args:     map[string]any{},
			wantStep: map[string]string{"amount": "7", "limit": "50"},
		}},
		{amount: 500, limit: 50, tc: compositeArgsCase{
			name: "int default equal to a forbidden decimal is denied", args: map[string]any{}, wantCheckDenied: true,
		}},
		{amount: 7, limit: 1000, tc: compositeArgsCase{
			name: "int default above a decimal bound is denied", args: map[string]any{}, wantCheckDenied: true,
		}},
		{amount: 7, limit: uint64(1000), tc: compositeArgsCase{
			name: "uint64 default above a decimal bound is denied", args: map[string]any{}, wantCheckDenied: true,
		}},
		{amount: 500, limit: 50, tc: compositeArgsCase{
			name:            "null string for a nullable parameter is authorized against its default",
			args:            map[string]any{"amount": "null"},
			wantCheckDenied: true,
		}},
		{amount: 7, limit: 50, tc: compositeArgsCase{
			name:     "null replaced by a mismatched default is not type-checked",
			args:     map[string]any{"label": nil},
			wantStep: map[string]string{"limit": "50"},
		}},
		{amount: 7, limit: 50, tc: compositeArgsCase{
			name:     "null string for a nullable parameter runs with its default",
			args:     map[string]any{"amount": "null"},
			wantStep: map[string]string{"amount": "7"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.tc.name, func(t *testing.T) {
			t.Parallel()
			runCompositeArgsCase(t, policies, params(tt.amount, tt.limit), stepArgs, tt.tc)
		})
	}
}

// compositeArgsCase is one call to the composite tool "wf".
type compositeArgsCase struct {
	name string
	args map[string]any
	// wantCheckDenied: CheckToolCall and CallTool both refuse admission.
	wantCheckDenied bool
	// wantInvalid: admission allows, CallTool refuses the argument's type.
	wantInvalid bool
	// wantStep holds step arguments, as rendered, that the backend receives
	// when the call runs.
	wantStep map[string]string
}

// runCompositeArgsCase calls the composite tool "wf", with the given parameter
// schema and one step passing stepArgs to be1.echo, through CheckToolCall and
// CallTool under the given Cedar policies, and checks the outcome tc expects.
func runCompositeArgsCase(
	t *testing.T, policies []string, params, stepArgs map[string]any, tc compositeArgsCase,
) {
	t.Helper()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t, policies...)
	cfg.WorkflowDefs = map[string]*composer.WorkflowDefinition{
		"wf": {
			Name:       "wf",
			Parameters: params,
			Steps: []composer.WorkflowStep{{
				ID:        "s1",
				Type:      composer.StepTypeTool,
				Tool:      "be1.echo",
				Arguments: stepArgs,
			}},
		},
	}

	echo := backendTool("be1.echo")
	echo.InputSchema = map[string]any{
		"type":       "object",
		"properties": map[string]any{"limit": map[string]any{"type": "integer"}},
	}
	m.reg.EXPECT().List(gomock.Any()).
		Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{echo},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"be1.echo": backendTarget()}},
	}, nil).AnyTimes()

	var gotStep map[string]any
	if !tc.wantCheckDenied && !tc.wantInvalid {
		m.client.EXPECT().
			CallTool(gomock.Any(), gomock.Any(), "be1.echo", gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, _ *vmcp.BackendTarget, _ string, args, _ map[string]any,
				_ map[string]string) (*vmcp.ToolCallResult, error) {
				gotStep = args
				return &vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil
			})
	}

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	original := maps.Clone(tc.args)

	checkErr := c.CheckToolCall(t.Context(), cedarIdentity(), "wf", tc.args)
	if tc.wantCheckDenied {
		require.ErrorIs(t, checkErr, vmcp.ErrAuthorizationFailed)
	} else {
		require.NoError(t, checkErr, "admission must allow the call")
	}

	got, err := c.CallTool(t.Context(), cedarIdentity(), "wf", tc.args, nil)
	switch {
	case tc.wantCheckDenied:
		require.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)
	case tc.wantInvalid:
		require.ErrorIs(t, err, vmcp.ErrInvalidInput)
		assert.NotErrorIs(t, err, vmcp.ErrAuthorizationFailed)
	default:
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.False(t, got.IsError)
		for key, want := range tc.wantStep {
			assert.Equal(t, want, fmt.Sprint(gotStep[key]),
				"step argument %q must be the value that was authorized", key)
		}
	}
	assert.Equal(t, original, tc.args, "caller args must not be mutated")
}
