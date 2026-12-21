// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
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

// TestAuthorizeToolAnnotationDefaults evaluates hint policies against the
// annotations a tools/call carries for a tool that declares no hints (all four
// MCP defaults) and for a tool that declares only readOnlyHint true (the other
// three defaulted, destructiveHint to false). It also covers a request with
// no annotations at all, where an unguarded attribute is an evaluation error.
func TestAuthorizeToolAnnotationDefaults(t *testing.T) {
	t.Parallel()

	const broadPermit = `permit(principal, action == Action::"call_tool", resource);`

	tests := []struct {
		name     string
		policies []string
		// allowed outcomes for the three annotation sets
		defaultsAllowed bool
		declaredAllowed bool
		noneAllowed     bool
		// noneErrors is set when evaluating the policy against the missing
		// attribute is an error rather than a plain non-match.
		noneErrors bool
	}{
		{
			name: "guarded forbid on destructiveHint",
			policies: []string{broadPermit,
				`forbid(principal, action == Action::"call_tool", resource) ` +
					`when { resource has destructiveHint && resource.destructiveHint == true };`},
			defaultsAllowed: false,
			declaredAllowed: true,
			noneAllowed:     true,
		},
		{
			name: "forbid mutating tools",
			policies: []string{broadPermit,
				`forbid(principal, action == Action::"call_tool", resource) ` +
					`when { resource has readOnlyHint && resource.readOnlyHint == false };`},
			defaultsAllowed: false,
			declaredAllowed: true,
			noneAllowed:     true,
		},
		{
			name: "forbid tools that declare no destructiveHint never matches a call",
			policies: []string{broadPermit,
				`forbid(principal, action == Action::"call_tool", resource) ` +
					`when { !(resource has destructiveHint) };`},
			defaultsAllowed: true,
			declaredAllowed: true,
			noneAllowed:     false,
		},
		{
			name: "permit matching the default values admits a tool without hints",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource) ` +
					`when { resource has readOnlyHint && resource.readOnlyHint == false };`},
			defaultsAllowed: true,
			declaredAllowed: false,
			noneAllowed:     false,
		},
		{
			name: "read-only permit denies a tool without hints",
			policies: []string{
				`permit(principal, action == Action::"call_tool", resource) ` +
					`when { resource has readOnlyHint && resource.readOnlyHint };`},
			defaultsAllowed: false,
			declaredAllowed: true,
			noneAllowed:     false,
		},
		{
			name: "unguarded forbid under a broad permit",
			policies: []string{broadPermit,
				`forbid(principal, action == Action::"call_tool", resource) ` +
					`when { resource.destructiveHint == true };`},
			defaultsAllowed: false,
			declaredAllowed: true,
			noneAllowed:     false,
			noneErrors:      true,
		},
	}

	defaults := authorizers.WithMCPDefaults(nil)
	declared := authorizers.WithMCPDefaults(&authorizers.ToolAnnotations{ReadOnlyHint: testBoolPtr(true)})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			authzr, err := NewCedarAuthorizer(ConfigOptions{Policies: tc.policies, EntitiesJSON: `[]`}, "")
			require.NoError(t, err)

			ctx := auth.WithIdentity(t.Context(), &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "user123",
				Claims:  jwt.MapClaims{"sub": "user123"},
			}})

			got, err := authzr.AuthorizeWithJWTClaims(authorizers.WithToolAnnotations(ctx, defaults),
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "tool", nil)
			require.NoError(t, err)
			assert.Equal(t, tc.defaultsAllowed, got, "tool without hints (MCP defaults)")

			got, err = authzr.AuthorizeWithJWTClaims(authorizers.WithToolAnnotations(ctx, declared),
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "tool", nil)
			require.NoError(t, err)
			assert.Equal(t, tc.declaredAllowed, got, "tool declaring only readOnlyHint true")

			got, err = authzr.AuthorizeWithJWTClaims(ctx,
				authorizers.MCPFeatureTool, authorizers.MCPOperationCall, "tool", nil)
			if tc.noneErrors {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.noneAllowed, got, "no annotations")
		})
	}
}
