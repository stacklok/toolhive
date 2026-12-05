// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
)

// withLogger overrides the logger the seam emits its warnings to. Used by tests
// to capture log output without mutating the global slog default.
func withLogger(logger *slog.Logger) cedarOption {
	return func(c *cedarAdmission) { c.logger = logger }
}

// withFilterBudget overrides the FilterTools deadline. Used by tests.
func withFilterBudget(budget time.Duration) cedarOption {
	return func(c *cedarAdmission) { c.filterBudget = budget }
}

// mockAuthorizer is a hand-rolled stub for the single-method authorizers.Authorizer
// (no generated mock exists; the issue specifies a hand-rolled stub, as
// pkg/authz/tool_filter_test.go does). It records each call — including what it
// observed in the context — so tests can assert the adapter re-injects identity
// and annotations before delegating.
type mockAuthorizer struct {
	results map[string]mockResult // keyed by resourceID
	calls   []mockCall
	// allowed, when set, decides by operation and takes precedence over results.
	allowed map[authorizers.MCPOperation]bool
	// blockRead makes tool:read wait for its context to end, like a hung PDP.
	blockRead bool
	// readErr, when set, is returned for tool:read.
	readErr error
	// reads counts the tool:read checks received.
	reads atomic.Int32
}

type mockResult struct {
	authorized bool
	err        error
}

type mockCall struct {
	feature          authorizers.MCPFeature
	operation        authorizers.MCPOperation
	resourceID       string
	args             map[string]interface{}
	identitySubject  string // "" when no identity was present in ctx
	identityPresent  bool
	resourceMetadata authorizers.ResourceMetadata
	metadataPresent  bool
}

func (m *mockAuthorizer) AuthorizeWithJWTClaims(
	ctx context.Context,
	feature authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	args map[string]interface{},
) (bool, error) {
	id, present := auth.IdentityFromContext(ctx)
	metadata, metadataPresent := authorizers.ResourceMetadataFromContext(ctx)
	call := mockCall{
		feature:          feature,
		operation:        operation,
		resourceID:       resourceID,
		args:             args,
		identityPresent:  present,
		resourceMetadata: metadata,
		metadataPresent:  metadataPresent,
	}
	if present && id != nil {
		call.identitySubject = id.Subject
	}
	m.calls = append(m.calls, call)

	if operation == authorizers.MCPOperationRead {
		m.reads.Add(1)
		if m.blockRead {
			<-ctx.Done()
			return false, ctx.Err()
		}
		if m.readErr != nil {
			return false, m.readErr
		}
	}
	if m.allowed != nil {
		return m.allowed[operation], nil
	}

	r, ok := m.results[resourceID]
	if !ok {
		return false, nil // default-deny for unlisted resources
	}
	return r.authorized, r.err
}

func boolPtr(b bool) *bool { return &b }

// cedarIdentity returns an identity the Cedar authorizer can resolve to a client
// ID, mirroring pkg/authz/tool_filter_test.go's cedarCtx.
func cedarIdentity() *auth.Identity {
	return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "user123",
		Name:    "Test User",
		Claims:  map[string]interface{}{"sub": "user123", "name": "Test User"},
	}}
}

// cedarAdmissionWith builds a cedarAdmission backed by a real Cedar authorizer
// compiled from the given policies.
func cedarAdmissionWith(t *testing.T, policies ...string) *cedarAdmission {
	t.Helper()
	a, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{Policies: policies, EntitiesJSON: "[]"}, "")
	require.NoError(t, err)
	return newCedarAdmission(a)
}

// cedarAuthzConfig builds the generic authz.Config New consumes, wrapping the
// given Cedar policies (mirrors factory/incoming.go's newCedarAuthzMiddleware).
func cedarAuthzConfig(t *testing.T, policies ...string) *authorizers.Config {
	t.Helper()
	cfg, err := authorizers.NewConfig(cedar.Config{
		Version: "1.0",
		Type:    cedar.ConfigType,
		Options: &cedar.ConfigOptions{Policies: policies, EntitiesJSON: "[]"},
	})
	require.NoError(t, err)
	return cfg
}

func toolNames(tools []vmcp.Tool) []string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name
	}
	return names
}

func TestCedarAdmission_FilterTools(t *testing.T) {
	t.Parallel()

	errAuth := errors.New("authorization failure")

	tests := []struct {
		name      string
		results   map[string]mockResult
		tools     []vmcp.Tool
		wantNames []string
	}{
		{
			name:      "empty tool list returns empty",
			results:   map[string]mockResult{},
			tools:     []vmcp.Tool{},
			wantNames: []string{},
		},
		{
			name: "filters out denied tools",
			results: map[string]mockResult{
				"allowed":  {authorized: true},
				"denied":   {authorized: false},
				"allowed2": {authorized: true},
			},
			tools:     []vmcp.Tool{{Name: "allowed"}, {Name: "denied"}, {Name: "allowed2"}},
			wantNames: []string{"allowed", "allowed2"},
		},
		{
			name: "skips tools whose authorizer errors (log-and-continue)",
			results: map[string]mockResult{
				"good":  {authorized: true},
				"error": {err: errAuth},
			},
			tools:     []vmcp.Tool{{Name: "good"}, {Name: "error"}},
			wantNames: []string{"good"},
		},
		{
			name: "annotated tools are still filtered",
			results: map[string]mockResult{
				"readonly": {authorized: true},
				"writable": {authorized: false},
			},
			tools: []vmcp.Tool{
				{Name: "readonly", Annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(true)}},
				{Name: "writable", Annotations: &vmcp.ToolAnnotations{DestructiveHint: boolPtr(true)}},
			},
			wantNames: []string{"readonly"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			adm := newCedarAdmission(&mockAuthorizer{results: tc.results})
			got, err := adm.FilterTools(context.Background(), cedarIdentity(), tc.tools)
			require.NoError(t, err)
			assert.Equal(t, tc.wantNames, toolNames(got))
		})
	}
}

func TestCedarAdmission_InvokesToolAuthorizerCorrectly(t *testing.T) {
	t.Parallel()

	mock := &mockAuthorizer{results: map[string]mockResult{"hinted": {authorized: true}, "plain": {authorized: true}}}
	adm := newCedarAdmission(mock)

	tools := []vmcp.Tool{
		{Name: "hinted", BackendID: "backend-a", Annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(true)}},
		{Name: "plain", BackendID: "backend-b"},
	}
	_, err := adm.FilterTools(context.Background(), cedarIdentity(), tools)
	require.NoError(t, err)

	require.Len(t, mock.calls, 2)
	for _, c := range mock.calls {
		assert.Equal(t, authorizers.MCPFeatureTool, c.feature)
		assert.Equal(t, authorizers.MCPOperationRead, c.operation)
		assert.True(t, c.identityPresent, "adapter must re-inject identity into ctx")
		assert.Equal(t, "user123", c.identitySubject)
		assert.True(t, c.metadataPresent, "adapter must inject trusted resource metadata")
	}
	// Trusted backend identity and annotations travel through one metadata channel.
	byName := map[string]mockCall{mock.calls[0].resourceID: mock.calls[0], mock.calls[1].resourceID: mock.calls[1]}
	require.NotNil(t, byName["hinted"].resourceMetadata.Annotations)
	assert.Equal(t, boolPtr(true), byName["hinted"].resourceMetadata.Annotations.ReadOnlyHint)
	assert.Equal(t, "backend-a", byName["hinted"].resourceMetadata.BackendID)
	assert.Nil(t, byName["plain"].resourceMetadata.Annotations)
	assert.Equal(t, "backend-b", byName["plain"].resourceMetadata.BackendID)
}

func TestCedarAdmission_AllowToolCall(t *testing.T) {
	t.Parallel()

	errAuth := errors.New("auth error")

	tests := []struct {
		name    string
		results map[string]mockResult
		tool    string
		wantOK  bool
		wantErr error
	}{
		{"allowed", map[string]mockResult{"t": {authorized: true}}, "t", true, nil},
		{"denied", map[string]mockResult{"t": {authorized: false}}, "t", false, nil},
		{"error propagated", map[string]mockResult{"t": {err: errAuth}}, "t", false, errAuth},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mock := &mockAuthorizer{results: tc.results}
			adm := newCedarAdmission(mock)
			ok, err := adm.AllowToolCall(context.Background(), cedarIdentity(), &vmcp.Tool{Name: tc.tool}, nil)
			assert.Equal(t, tc.wantOK, ok)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, mock.calls, 1)
			assert.Equal(t, authorizers.MCPFeatureTool, mock.calls[0].feature)
			assert.Equal(t, authorizers.MCPOperationCall, mock.calls[0].operation)
			assert.True(t, mock.calls[0].identityPresent)
		})
	}
}

func TestCedarAdmission_BackendScopedPolicy(t *testing.T) {
	t.Parallel()

	adm := cedarAdmissionWith(t,
		`permit(principal, action == Action::"call_tool", resource in Backend::"backend-a");`)
	id := cedarIdentity()
	ctx := context.Background()

	allowed := vmcp.Tool{Name: "manually-renamed", BackendID: "backend-a"}
	nameSpoof := vmcp.Tool{Name: "backend-a_looks-allowed", BackendID: "backend-b"}
	composite := vmcp.Tool{Name: "workflow", BackendID: ""}

	got, err := adm.FilterTools(ctx, id, []vmcp.Tool{allowed, nameSpoof, composite})
	require.NoError(t, err)
	assert.Equal(t, []string{"manually-renamed"}, toolNames(got),
		"authorization must use BackendID rather than the advertised name")
	listed := make(map[string]bool, len(got))
	for _, tool := range got {
		listed[tool.Name] = true
	}

	for _, tc := range []struct {
		name string
		tool *vmcp.Tool
		want bool
	}{
		{name: "matching backend", tool: &allowed, want: true},
		{name: "misleading name from another backend", tool: &nameSpoof, want: false},
		{name: "empty BackendID", tool: &composite, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ok, err := adm.AllowToolCall(ctx, id, tc.tool, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ok)
			assert.Equal(t, listed[tc.tool.Name], ok,
				"tools/list and tools/call must make the same backend-scoped decision")
		})
	}
}

func TestCedarAdmission_BackendScopedForbidDoesNotApplyToComposite(t *testing.T) {
	t.Parallel()

	adm := cedarAdmissionWith(t,
		`permit(principal, action == Action::"call_tool", resource);`,
		`forbid(principal, action == Action::"call_tool", resource in Backend::"backend-a");`,
	)
	id := cedarIdentity()
	ctx := context.Background()

	forbiddenBackend := vmcp.Tool{Name: "charge", BackendID: "backend-a"}
	otherBackend := vmcp.Tool{Name: "search", BackendID: "backend-b"}
	composite := vmcp.Tool{Name: "deploy-and-charge"}
	tools := []vmcp.Tool{forbiddenBackend, otherBackend, composite}

	got, err := adm.FilterTools(ctx, id, tools)
	require.NoError(t, err)
	assert.Equal(t, []string{"search", "deploy-and-charge"}, toolNames(got),
		"a composite has no Backend parent, so only the broader permit applies")

	want := map[string]bool{
		"charge":            false,
		"search":            true,
		"deploy-and-charge": true,
	}
	for i := range tools {
		tool := &tools[i]
		t.Run(tool.Name, func(t *testing.T) {
			t.Parallel()

			ok, err := adm.AllowToolCall(ctx, id, tool, nil)
			require.NoError(t, err)
			assert.Equal(t, want[tool.Name], ok)
		})
	}
}

// TestCedarAdmission_AllowToolCall_ForwardsArgs asserts the call's args reach the
// authorizer (the arg-gated-policy input path), both via the mock and against a
// real Cedar arg-gated policy (mirroring pkg/authz TestAuthorizeToolCall_WithArguments).
func TestCedarAdmission_AllowToolCall_ForwardsArgs(t *testing.T) {
	t.Parallel()

	t.Run("args reach the authorizer", func(t *testing.T) {
		t.Parallel()
		mock := &mockAuthorizer{results: map[string]mockResult{"deploy": {authorized: true}}}
		adm := newCedarAdmission(mock)
		args := map[string]any{"mode": "safe"}

		_, err := adm.AllowToolCall(context.Background(), cedarIdentity(), &vmcp.Tool{Name: "deploy"}, args)
		require.NoError(t, err)
		require.Len(t, mock.calls, 1)
		assert.Equal(t, args, mock.calls[0].args, "call args must flow through to the authorizer")
	})

	t.Run("cedar arg-gated policy evaluates the args", func(t *testing.T) {
		t.Parallel()
		// Cedar sees args under an "arg_" prefix (preprocessed by the authorizer);
		// permit only when arg_mode == "safe".
		adm := cedarAdmissionWith(t,
			`permit(principal, action == Action::"call_tool", resource == Tool::"deploy") when { context.arg_mode == "safe" };`)
		id := cedarIdentity()

		ok, err := adm.AllowToolCall(context.Background(), id, &vmcp.Tool{Name: "deploy"}, map[string]any{"mode": "safe"})
		require.NoError(t, err)
		assert.True(t, ok, "permitted when args satisfy the policy")

		ok, _ = adm.AllowToolCall(context.Background(), id, &vmcp.Tool{Name: "deploy"}, map[string]any{"mode": "dangerous"})
		assert.False(t, ok, "denied when args do not satisfy the policy")
	})
}

func TestFindAdvertisedTool(t *testing.T) {
	t.Parallel()
	tools := []vmcp.Tool{{Name: "a"}, {Name: "b"}}

	tests := []struct {
		name      string
		tools     []vmcp.Tool
		find      string
		wantFound bool
	}{
		{"present first", tools, "a", true},
		{"present last", tools, "b", true},
		{"absent", tools, "missing", false},
		{"empty list", nil, "a", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := findAdvertisedTool(tc.tools, tc.find)
			if tc.wantFound {
				require.NotNil(t, got)
				assert.Equal(t, tc.find, got.Name)
			} else {
				assert.Nil(t, got)
			}
		})
	}
}

func TestCedarAdmission_FilterResourcesAndPrompts(t *testing.T) {
	t.Parallel()

	t.Run("resources", func(t *testing.T) {
		t.Parallel()
		mock := &mockAuthorizer{results: map[string]mockResult{
			"res-a": {authorized: true},
			"res-b": {authorized: false},
			"res-c": {err: errors.New("boom")}, // skipped
		}}
		adm := newCedarAdmission(mock)
		got, err := adm.FilterResources(context.Background(), cedarIdentity(),
			[]vmcp.Resource{{URI: "res-a"}, {URI: "res-b"}, {URI: "res-c"}})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "res-a", got[0].URI)
		assert.Equal(t, authorizers.MCPFeatureResource, mock.calls[0].feature)
		assert.Equal(t, authorizers.MCPOperationRead, mock.calls[0].operation)
	})

	t.Run("prompts", func(t *testing.T) {
		t.Parallel()
		mock := &mockAuthorizer{results: map[string]mockResult{
			"p-a": {authorized: true},
			"p-b": {authorized: false},
		}}
		adm := newCedarAdmission(mock)
		got, err := adm.FilterPrompts(context.Background(), cedarIdentity(),
			[]vmcp.Prompt{{Name: "p-a"}, {Name: "p-b"}})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "p-a", got[0].Name)
		assert.Equal(t, authorizers.MCPFeaturePrompt, mock.calls[0].feature)
		assert.Equal(t, authorizers.MCPOperationGet, mock.calls[0].operation)
	})
}

func TestCedarAdmission_AllowResourceReadAndPromptGet(t *testing.T) {
	t.Parallel()

	mock := &mockAuthorizer{results: map[string]mockResult{
		"harness://static/res-a": {authorized: true},
		"p-a":                    {authorized: false},
	}}
	adm := newCedarAdmission(mock)

	ok, err := adm.AllowResourceRead(context.Background(), cedarIdentity(), &vmcp.Resource{URI: "harness://static/res-a"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, authorizers.MCPFeatureResource, mock.calls[0].feature)
	assert.Equal(t, authorizers.MCPOperationRead, mock.calls[0].operation)

	ok, err = adm.AllowPromptGet(context.Background(), cedarIdentity(), &vmcp.Prompt{Name: "p-a"})
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, authorizers.MCPFeaturePrompt, mock.calls[1].feature)
	assert.Equal(t, authorizers.MCPOperationGet, mock.calls[1].operation)
}

// TestCedarAdmission_WithCedarAuthorizer exercises the seam against a real Cedar
// authorizer, mirroring pkg/authz/tool_filter_test.go's Cedar cases, and covers
// the nil-identity edge: the adapter re-injects identity, so ErrMissingPrincipal
// only surfaces for a genuinely nil identity — and filter/call agree (both deny).
func TestCedarAdmission_WithCedarAuthorizer(t *testing.T) {
	t.Parallel()

	adm := cedarAdmissionWith(t,
		`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
		`permit(principal, action == Action::"read_resource", resource == Resource::"harness://static/res-a");`,
		`permit(principal, action == Action::"get_prompt", resource == Prompt::"p-a");`,
	)
	id := cedarIdentity()
	ctx := context.Background()

	t.Run("tools filter and call agree", func(t *testing.T) {
		t.Parallel()
		got, err := adm.FilterTools(ctx, id, []vmcp.Tool{{Name: "weather"}, {Name: "calculator"}})
		require.NoError(t, err)
		assert.Equal(t, []string{"weather"}, toolNames(got))

		ok, err := adm.AllowToolCall(ctx, id, &vmcp.Tool{Name: "weather"}, nil)
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowToolCall(ctx, id, &vmcp.Tool{Name: "calculator"}, nil)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("resource and prompt parity", func(t *testing.T) {
		t.Parallel()
		ok, err := adm.AllowResourceRead(ctx, id, &vmcp.Resource{URI: "harness://static/res-a"})
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowResourceRead(ctx, id, &vmcp.Resource{URI: "harness://static/res-b"})
		require.NoError(t, err)
		assert.False(t, ok)

		ok, err = adm.AllowPromptGet(ctx, id, &vmcp.Prompt{Name: "p-a"})
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowPromptGet(ctx, id, &vmcp.Prompt{Name: "p-b"})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("nil identity denies consistently", func(t *testing.T) {
		t.Parallel()
		// FilterTools skips the tool (per-tool ErrMissingPrincipal -> log-and-continue).
		got, err := adm.FilterTools(ctx, nil, []vmcp.Tool{{Name: "weather"}})
		require.NoError(t, err)
		assert.Empty(t, got)
		// AllowToolCall surfaces the missing-principal error (deny).
		ok, err := adm.AllowToolCall(ctx, nil, &vmcp.Tool{Name: "weather"}, nil)
		require.Error(t, err)
		assert.False(t, ok)
	})
}

// TestCedarAdmission_AnnotationWhenClause covers R1(2): policies keyed on
// annotations (resource.readOnlyHint) evaluate using core-sourced Tool.Annotations
// identically for both the list filter and the call.
func TestCedarAdmission_AnnotationWhenClause(t *testing.T) {
	t.Parallel()

	adm := cedarAdmissionWith(t,
		`permit(principal, action == Action::"call_tool", resource) when { resource.readOnlyHint == true };`)
	id := cedarIdentity()
	ctx := context.Background()

	readOnly := vmcp.Tool{Name: "ro", Annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(true)}}
	writable := vmcp.Tool{Name: "rw", Annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(false)}}

	got, err := adm.FilterTools(ctx, id, []vmcp.Tool{readOnly, writable})
	require.NoError(t, err)
	assert.Equal(t, []string{"ro"}, toolNames(got), "readOnlyHint-gated allow keeps only the read-only tool")

	ok, err := adm.AllowToolCall(ctx, id, &readOnly, nil)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = adm.AllowToolCall(ctx, id, &writable, nil)
	require.NoError(t, err)
	assert.False(t, ok, "the call enforces the same readOnlyHint decision as the filter")
}

// TestCedarAdmission_AllowToolCallFillsMissingHints covers the MCP defaults on the
// call path: every hint a tool does not declare is evaluated at its default, so the
// has-guarded destructive forbid matches a tool without hints. The list filter
// evaluates only the hints the tool declares.
func TestCedarAdmission_AllowToolCallFillsMissingHints(t *testing.T) {
	t.Parallel()

	const (
		broadPermit = `permit(principal, action == Action::"call_tool", resource);`
		guarded     = `forbid(principal, action == Action::"call_tool", resource) ` +
			`when { resource has destructiveHint && resource.destructiveHint == true };`
		readOnlyPermit = `permit(principal, action == Action::"call_tool", resource) ` +
			`when { resource has readOnlyHint && resource.readOnlyHint };`
	)

	tests := []struct {
		name        string
		policies    []string
		annotations *vmcp.ToolAnnotations
		wantListed  bool
		wantCall    bool
	}{
		{
			name:       "tool without annotations is denied by the guarded forbid",
			policies:   []string{broadPermit, guarded},
			wantListed: true,
			wantCall:   false,
		},
		{
			name:        "tool with only a title is denied by the guarded forbid",
			policies:    []string{broadPermit, guarded},
			annotations: &vmcp.ToolAnnotations{Title: "Plain"},
			wantListed:  true,
			wantCall:    false,
		},
		{
			name:        "tool with only readOnlyHint false gets destructiveHint true",
			policies:    []string{broadPermit, guarded},
			annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(false)},
			wantListed:  true,
			wantCall:    false,
		},
		{
			name:        "tool declaring only readOnlyHint true is allowed",
			policies:    []string{broadPermit, guarded},
			annotations: &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(true)},
			wantListed:  true,
			wantCall:    true,
		},
		{
			name:        "tool declaring destructiveHint false is allowed",
			policies:    []string{broadPermit, guarded},
			annotations: &vmcp.ToolAnnotations{DestructiveHint: boolPtr(false)},
			wantListed:  true,
			wantCall:    true,
		},
		{
			name:        "tool declaring destructiveHint true is hidden and denied",
			policies:    []string{broadPermit, guarded},
			annotations: &vmcp.ToolAnnotations{DestructiveHint: boolPtr(true)},
			wantListed:  false,
			wantCall:    false,
		},
		{
			name:       "read-only permit denies a tool without annotations",
			policies:   []string{readOnlyPermit},
			wantListed: false,
			wantCall:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			adm := cedarAdmissionWith(t, tc.policies...)
			ctx := context.Background()
			tool := vmcp.Tool{Name: "tool", BackendID: testBackendID, Annotations: tc.annotations}
			var before *vmcp.ToolAnnotations
			if tc.annotations != nil {
				copied := *tc.annotations
				before = &copied
			}

			listed, err := adm.FilterTools(ctx, cedarIdentity(), []vmcp.Tool{tool})
			require.NoError(t, err)
			assert.Equal(t, tc.wantListed, len(listed) == 1, "listed")

			ok, err := adm.AllowToolCall(ctx, cedarIdentity(), &tool, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCall, ok, "call allowed")
			assert.Equal(t, before, tool.Annotations, "the advertised annotations must not be modified")
		})
	}
}

// TestNewAdmission covers construction and R1(3): a nil Authz yields an allow-all
// seam (every Filter* returns its input unchanged, every Allow* returns true).
func TestNewAdmission(t *testing.T) {
	t.Parallel()

	t.Run("nil config is allow-all", func(t *testing.T) {
		t.Parallel()
		adm, err := newAdmission(nil, "")
		require.NoError(t, err)
		ctx := context.Background()

		tools := []vmcp.Tool{{Name: "a"}, {Name: "b"}}
		gotTools, err := adm.FilterTools(ctx, nil, tools)
		require.NoError(t, err)
		assert.Equal(t, tools, gotTools)

		resources := []vmcp.Resource{{URI: "r"}}
		gotRes, err := adm.FilterResources(ctx, nil, resources)
		require.NoError(t, err)
		assert.Equal(t, resources, gotRes)

		prompts := []vmcp.Prompt{{Name: "p"}}
		gotPrompts, err := adm.FilterPrompts(ctx, nil, prompts)
		require.NoError(t, err)
		assert.Equal(t, prompts, gotPrompts)

		ok, err := adm.AllowToolCall(ctx, nil, &vmcp.Tool{Name: "a"}, nil)
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowResourceRead(ctx, nil, &vmcp.Resource{URI: "r"})
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowPromptGet(ctx, nil, &vmcp.Prompt{Name: "p"})
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("cedar config builds an enforcing seam", func(t *testing.T) {
		t.Parallel()
		adm, err := newAdmission(
			cedarAuthzConfig(t, `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`),
			"test-vmcp")
		require.NoError(t, err)

		ok, err := adm.AllowToolCall(context.Background(), cedarIdentity(), &vmcp.Tool{Name: "weather"}, nil)
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = adm.AllowToolCall(context.Background(), cedarIdentity(), &vmcp.Tool{Name: "calculator"}, nil)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("non-native authorizer lists tools through the tool:read fallback", func(t *testing.T) {
		t.Parallel()
		// The stub does not answer tool:read itself (no ToolReadNative), so it denies
		// tool:read and allows tool:call. Only the decorator in newCedarAdmission can make
		// weather visible; without it FilterTools would hide every tool. Cedar answers
		// tool:read natively and never takes this path, so the stub is what tests it.
		adm := newCedarAdmission(callOnlyStub{allow: "weather"})

		filtered, err := adm.FilterTools(context.Background(), cedarIdentity(), []vmcp.Tool{
			{Name: "weather"},
			{Name: "calculator"},
		})
		require.NoError(t, err)
		require.Len(t, filtered, 1)
		assert.Equal(t, "weather", filtered[0].Name)
	})

	t.Run("empty server name with authz errors", func(t *testing.T) {
		t.Parallel()
		_, err := newAdmission(
			cedarAuthzConfig(t, `permit(principal, action == Action::"call_tool", resource == Tool::"weather");`),
			"")
		require.Error(t, err)
		assert.ErrorIs(t, err, vmcp.ErrInvalidConfig)
	})

	t.Run("unsupported authz type errors", func(t *testing.T) {
		t.Parallel()
		bad, err := authorizers.NewConfig(struct {
			Version string `json:"version"`
			Type    string `json:"type"`
		}{Version: "1.0", Type: "definitely-not-registered"})
		require.NoError(t, err)

		_, err = newAdmission(bad, "")
		require.Error(t, err)
		assert.ErrorIs(t, err, vmcp.ErrInvalidConfig)
	})
}

// TestAdmission_ListCallLookupEnforceSameDecision covers R1(1) end-to-end through
// the core: a tool denied by Cedar is omitted from ListTools, refused by CallTool,
// and unresolvable via LookupTool — closing the "list says yes / call says no" gap.
func TestAdmission_ListCallLookupEnforceSameDecision(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t,
		`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`)

	rt := &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"weather": backendTarget()}}
	m.reg.EXPECT().List(gomock.Any()).
		Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("weather"), backendTool("calculator")},
		RoutingTable: rt,
	}, nil).AnyTimes()

	// Only the permitted tool ever reaches the backend.
	want := &vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}
	m.client.EXPECT().CallTool(gomock.Any(), gomock.Any(), "weather", gomock.Any(), gomock.Any(), gomock.Any()).Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	id := cedarIdentity()

	// List: the denied tool is omitted.
	tools, err := c.ListTools(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []string{"weather"}, toolNames(tools))

	// Call: the permitted tool routes; the denied tool is refused (same decision).
	got, err := c.CallTool(ctx, id, "weather", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	_, err = c.CallTool(ctx, id, "calculator", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)

	// Lookup: the denied tool is unresolvable; the permitted one resolves.
	_, err = c.LookupTool(ctx, id, "calculator")
	assert.ErrorIs(t, err, vmcp.ErrNotFound)
	tool, err := c.LookupTool(ctx, id, "weather")
	require.NoError(t, err)
	assert.Equal(t, "weather", tool.Name)
}

// TestAdmission_AnnotationGatedDecisionMatchesListAndCall confirms (MEDIUM follow-up)
// that an annotation-gated policy (resource.readOnlyHint) reaches the same verdict
// for ListTools and CallTool through the core: CallTool sources the tool's
// annotations from the advertised set (findAdvertisedTool), so the read-only tool is
// both advertised and callable while the writable tool is both filtered and denied.
func TestAdmission_AnnotationGatedDecisionMatchesListAndCall(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t,
		`permit(principal, action == Action::"call_tool", resource) when { resource.readOnlyHint == true };`)

	ro := backendTool("ro")
	ro.Annotations = &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(true)}
	rw := backendTool("rw")
	rw.Annotations = &vmcp.ToolAnnotations{ReadOnlyHint: boolPtr(false)}

	rt := &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"ro": backendTarget(), "rw": backendTarget()}}
	m.reg.EXPECT().List(gomock.Any()).
		Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{ro, rw},
		RoutingTable: rt,
	}, nil).AnyTimes()

	// Only the read-only tool is callable, so only it reaches the backend.
	want := &vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}
	m.client.EXPECT().CallTool(gomock.Any(), gomock.Any(), "ro", gomock.Any(), gomock.Any(), gomock.Any()).Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	id := cedarIdentity()

	tools, err := c.ListTools(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []string{"ro"}, toolNames(tools), "only the read-only tool is advertised")

	got, err := c.CallTool(ctx, id, "ro", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, want, got, "the read-only tool is callable — annotations flow through CallTool")

	_, err = c.CallTool(ctx, id, "rw", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed, "the writable tool is denied identically to the list filter")
}

// TestAdmission_ResourceAndPromptDenyThroughCore confirms the deny wiring is
// present on the resource and prompt call paths (the seam refuses before routing,
// so no backend client call is made).
func TestAdmission_ResourceAndPromptDenyThroughCore(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t,
		`permit(principal, action == Action::"read_resource", resource == Resource::"res-a");`,
		`permit(principal, action == Action::"get_prompt", resource == Prompt::"p-a");`,
	)

	m.reg.EXPECT().List(gomock.Any()).Return(nil).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Resources:    []vmcp.Resource{{URI: "res-a", BackendID: testBackendID}, {URI: "res-b", BackendID: testBackendID}},
		Prompts:      []vmcp.Prompt{{Name: "p-a", BackendID: testBackendID}, {Name: "p-b", BackendID: testBackendID}},
		RoutingTable: &vmcp.RoutingTable{},
	}, nil).AnyTimes()

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	id := cedarIdentity()

	resources, err := c.ListResources(ctx, id)
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, "res-a", resources[0].URI)

	_, err = c.ReadResource(ctx, id, "res-b")
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)

	prompts, err := c.ListPrompts(ctx, id)
	require.NoError(t, err)
	require.Len(t, prompts, 1)
	assert.Equal(t, "p-a", prompts[0].Name)

	_, err = c.GetPrompt(ctx, id, "p-b", nil)
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed)
}

// TestAdmission_CallToolForwardsArgsToAuthorizer proves call arguments flow the full
// chain CallTool -> AllowToolCall -> authorizer: an arg-gated Cedar policy permits the
// call only when the args satisfy it, so the permitted args route to the backend and
// the failing args are denied with ErrAuthorizationFailed.
func TestAdmission_CallToolForwardsArgsToAuthorizer(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t,
		`permit(principal, action == Action::"call_tool", resource == Tool::"deploy") when { context.arg_mode == "safe" };`)

	rt := &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"deploy": backendTarget()}}
	m.reg.EXPECT().List(gomock.Any()).
		Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{backendTool("deploy")},
		RoutingTable: rt,
	}, nil).AnyTimes()

	// Only the args-satisfying call reaches the backend.
	want := &vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}
	m.client.EXPECT().CallTool(gomock.Any(), gomock.Any(), "deploy", gomock.Any(), gomock.Any(), gomock.Any()).Return(want, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	id := cedarIdentity()

	got, err := c.CallTool(ctx, id, "deploy", map[string]any{"mode": "safe"}, nil)
	require.NoError(t, err)
	assert.Equal(t, want, got, "args satisfying the policy flow through and the call routes")

	_, err = c.CallTool(ctx, id, "deploy", map[string]any{"mode": "dangerous"}, nil)
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed, "args failing the policy deny the call — args reached the authorizer")
}

// TestAdmission_CallToolNilAdvertisedToolDeniesUnderAnnotationPolicy exercises
// findAdvertisedTool's nil branch end-to-end: a name that is routable but absent from
// the advertised Tools is called with a synthesized bare Tool{Name}, which admission
// evaluates with the MCP default hints, so the has-guarded destructive forbid denies
// it — proving routing is not reached (no backend client call) and correcting the
// prior "unroutable" assumption. Without the defaults the forbid would not match, the
// broad permit would admit the name, and CallTool would answer ErrNotFound instead.
func TestAdmission_CallToolNilAdvertisedToolDeniesUnderAnnotationPolicy(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)
	cfg.ServerName = "test-vmcp"
	cfg.Authz = cedarAuthzConfig(t,
		`permit(principal, action == Action::"call_tool", resource);`,
		`forbid(principal, action == Action::"call_tool", resource) `+
			`when { resource has destructiveHint && resource.destructiveHint == true };`)

	// "ghost" is in the routing table but NOT in the advertised Tools.
	rt := &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"ghost": backendTarget()}}
	m.reg.EXPECT().List(gomock.Any()).
		Return([]vmcp.Backend{{ID: testBackendID, HealthStatus: vmcp.BackendHealthy}}).AnyTimes()
	m.agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        nil,
		RoutingTable: rt,
	}, nil).AnyTimes()
	// No client.CallTool expectation: the call is denied before routing.

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	_, err = c.CallTool(context.Background(), cedarIdentity(), "ghost", nil, nil)
	assert.ErrorIs(t, err, vmcp.ErrAuthorizationFailed,
		"a routable name absent from the advertised set is evaluated with the MCP defaults and denied")
}

// TestAdmission_IdentityNeverLogged covers R1(5): the seam passes *auth.Identity
// through unchanged and never logs identity/token material, even on the per-tool
// skip path. The seam logs through an injected logger (withLogger), so the test
// captures output WITHOUT swapping the process-global slog default — that global
// swap raced (-race) against parallel sibling tests that also log.
func TestAdmission_IdentityNeverLogged(t *testing.T) {
	t.Parallel()
	const secret = "super-secret-token-value"

	// An erroring authorizer drives the FilterTools skip-warning so the assertion
	// is not vacuous.
	mock := &mockAuthorizer{results: map[string]mockResult{"boom": {err: errors.New("policy eval failed")}}}
	var buf bytes.Buffer
	adm := newCedarAdmission(mock,
		withLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))))

	id := &auth.Identity{
		PrincipalInfo:  auth.PrincipalInfo{Subject: "user", Claims: map[string]interface{}{"secret": secret}},
		Token:          secret,
		UpstreamTokens: map[string]string{"github": secret},
	}

	_, _ = adm.FilterTools(context.Background(), id, []vmcp.Tool{{Name: "boom"}})

	logs := buf.String()
	require.NotEmpty(t, logs, "expected a skip warning so the assertion is not vacuous")
	assert.NotContains(t, logs, secret, "identity token must never be logged")
}

func TestCedarAdmission_ReadGrantListsButDoesNotAllowCall(t *testing.T) {
	t.Parallel()

	adm := newCedarAdmission(&mockAuthorizer{allowed: map[authorizers.MCPOperation]bool{authorizers.MCPOperationRead: true}})
	tool := vmcp.Tool{Name: "weather"}

	filtered, err := adm.FilterTools(context.Background(), cedarIdentity(), []vmcp.Tool{tool})
	require.NoError(t, err)
	require.Len(t, filtered, 1)

	ok, err := adm.AllowToolCall(context.Background(), cedarIdentity(), &tool, nil)
	require.NoError(t, err)
	assert.False(t, ok, "tool:read must never allow invocation")
}

func TestCedarAdmission_FilterToolsStopsAtSharedDeadline(t *testing.T) {
	t.Parallel()

	mock := &mockAuthorizer{
		allowed:   map[authorizers.MCPOperation]bool{authorizers.MCPOperationCall: true},
		blockRead: true,
	}
	adm := newCedarAdmission(mock, withFilterBudget(50*time.Millisecond))
	// The outer timeout only keeps this test from hanging if the shared deadline is removed.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	filtered, err := adm.FilterTools(ctx, cedarIdentity(), []vmcp.Tool{{Name: "alpha"}, {Name: "beta"}, {Name: "gamma"}})

	require.NoError(t, err)
	assert.Empty(t, filtered, "no tool may be listed through the tool:call fallback after a timeout")
	assert.Equal(t, int32(1), mock.reads.Load(), "the filter must stop at the first expired check")
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestCedarAdmission_FilterToolsHidesToolOnReadError(t *testing.T) {
	t.Parallel()

	mock := &mockAuthorizer{
		allowed: map[authorizers.MCPOperation]bool{authorizers.MCPOperationCall: true},
		readErr: errors.New("PDP rejected mcp:tool:read"),
	}
	adm := newCedarAdmission(mock)

	filtered, err := adm.FilterTools(context.Background(), cedarIdentity(), []vmcp.Tool{{Name: "weather"}})

	require.NoError(t, err)
	assert.Empty(t, filtered, "a tool:read error hides the tool without a tool:call check")
	assert.Len(t, mock.calls, 1, "tool:call must not be asked after a tool:read error")
}

// callOnlyStub is a non-native authorizer: it denies tool:read for every tool and allows
// tool:call only for allow. It does not implement ToolReadNative, so the decorator must
// fall back from tool:read to tool:call for it.
type callOnlyStub struct {
	allow string
}

func (s callOnlyStub) AuthorizeWithJWTClaims(
	_ context.Context,
	_ authorizers.MCPFeature,
	operation authorizers.MCPOperation,
	resourceID string,
	_ map[string]interface{},
) (bool, error) {
	return operation == authorizers.MCPOperationCall && resourceID == s.allow, nil
}
