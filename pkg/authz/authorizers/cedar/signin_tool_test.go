// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cedar

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
)

// TestSignInToolAdmission checks the policy patterns docs/authz.md gives for
// the sign-in tool vMCP lists for a backend whose user has not connected: a
// Tool of the backend with no annotations, listed under read_tool and called
// under call_tool like any other tool.
func TestSignInToolAdmission(t *testing.T) {
	t.Parallel()

	const (
		backendScoped = `permit(principal in THVGroup::"github-users", ` +
			`action in [Action::"call_tool", Action::"read_tool"], resource in Backend::"github");`
		annotationOnly = `permit(principal, action in [Action::"call_tool", Action::"read_tool"], resource) ` +
			`when { resource has readOnlyHint && resource.readOnlyHint == true };`
		namePermit = `permit(principal in THVGroup::"github-users", ` +
			`action in [Action::"call_tool", Action::"read_tool"], resource in Backend::"github") ` +
			`when { resource.name == "github_sign_in" };`
		nameAllowlist = `permit(principal, action in [Action::"call_tool", Action::"read_tool"], resource) ` +
			`when { [Tool::"search", Tool::"github_sign_in"].contains(resource) };`
	)
	readOnly := &authorizers.ToolAnnotations{ReadOnlyHint: testBoolPtr(true)}

	tests := []struct {
		name     string
		policies []string
		tool     string
		// annotations is nil for the sign-in tool, which carries none.
		annotations *authorizers.ToolAnnotations
		member      bool
		want        bool
	}{
		{name: "backend-scoped policy admits a member to the sign-in tool", policies: []string{backendScoped},
			tool: "github_sign_in", member: true, want: true},
		{name: "annotation-only policy hides the sign-in tool", policies: []string{annotationOnly},
			tool: "github_sign_in", member: true, want: false},
		{name: "annotation-only policy admits a read-only real tool", policies: []string{annotationOnly},
			tool: "search", annotations: readOnly, member: true, want: true},
		{name: "member is admitted by the added name permit", policies: []string{annotationOnly, namePermit},
			tool: "github_sign_in", member: true, want: true},
		{name: "non-member is denied by the added name permit", policies: []string{annotationOnly, namePermit},
			tool: "github_sign_in", member: false, want: false},
		{name: "name allowlist admits the sign-in tool", policies: []string{nameAllowlist},
			tool: "github_sign_in", member: false, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			authorizer, err := NewCedarAuthorizer(ConfigOptions{
				Policies: tc.policies, EntitiesJSON: `[]`, GroupClaimName: "groups",
			}, "")
			require.NoError(t, err)

			groups := []any{"marketing"}
			if tc.member {
				groups = []any{"github-users"}
			}
			claims := jwt.MapClaims{"sub": "user1", "groups": groups}
			ctx := auth.WithIdentity(t.Context(), &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "user1", Claims: claims},
			})
			ctx = authorizers.WithResourceMetadata(ctx, authorizers.ResourceMetadata{
				BackendID: "github", Annotations: tc.annotations,
			})

			for _, op := range []authorizers.MCPOperation{authorizers.MCPOperationRead, authorizers.MCPOperationCall} {
				got, err := authorizer.AuthorizeWithJWTClaims(ctx, authorizers.MCPFeatureTool, op, tc.tool, nil)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got, "operation %s", op)
			}
		})
	}
}
