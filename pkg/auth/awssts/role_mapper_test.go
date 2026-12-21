// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package awssts_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/awssts"
	"github.com/stacklok/toolhive/pkg/celmatcher"
)

func intPtr(v int) *int { return &v }

func TestValidateRoleArn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		roleArn string
		wantErr bool
	}{
		// Valid ARNs
		{
			name:    "valid standard role",
			roleArn: "arn:aws:iam::123456789012:role/MyRole",
			wantErr: false,
		},
		{
			name:    "valid role with path",
			roleArn: "arn:aws:iam::123456789012:role/service-role/MyRole",
			wantErr: false,
		},
		{
			name:    "valid china partition",
			roleArn: "arn:aws-cn:iam::123456789012:role/MyRole",
			wantErr: false,
		},
		// Invalid ARNs
		{
			name:    "empty string",
			roleArn: "",
			wantErr: true,
		},
		{
			name:    "invalid format",
			roleArn: "not-an-arn",
			wantErr: true,
		},
		{
			name:    "non-IAM service",
			roleArn: "arn:aws:s3:::my-bucket",
			wantErr: true,
		},
		{
			name:    "IAM user instead of role",
			roleArn: "arn:aws:iam::123456789012:user/MyUser",
			wantErr: true,
		},
		{
			name:    "invalid account ID length",
			roleArn: "arn:aws:iam::12345:role/MyRole",
			wantErr: true,
		},
		{
			name:    "non-digit characters in account ID",
			roleArn: "arn:aws:iam::12345678901a:role/MyRole",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := awssts.ValidateRoleArn(tt.roleArn)
			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, awssts.ErrInvalidRoleArn)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestNewRoleMapper(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cfg       *awssts.Config
		wantErr   bool
		wantErrIs error
	}{
		{
			name:    "nil config returns error",
			cfg:     nil,
			wantErr: true,
		},
		{
			name: "simple claim mapping",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    "admins",
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
		},
		{
			name: "invalid CEL matcher",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Matcher:  `invalid syntax here`,
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
			wantErr:   true,
			wantErrIs: awssts.ErrInvalidMatcher,
		},
		{
			name: "CEL matcher ranging over another macro's result",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Matcher:  "[1]" + strings.Repeat(".map(a, {a: a})", 10) + ".size() > 0",
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
			wantErr:   true,
			wantErrIs: celmatcher.ErrUnsupportedShape,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rm, err := awssts.NewRoleMapper(tt.cfg)
			if !tt.wantErr {
				require.NoError(t, err)
				assert.NotNil(t, rm)
				return
			}
			require.Error(t, err)
			if tt.wantErrIs != nil {
				assert.ErrorIs(t, err, tt.wantErrIs)
			}
			assert.Nil(t, rm)
		})
	}
}

func TestRoleMapper_SelectRole(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		cfg      *awssts.Config
		claims   map[string]any
		expected string
		wantErr  error
	}{
		// Simple claim matching with default fallback
		{
			name: "match admins group",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				RoleClaim:       "groups",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
					{Claim: "developers", RoleArn: "arn:aws:iam::123456789012:role/DevRole", Priority: intPtr(2)},
				},
			},
			claims:   map[string]any{"sub": "user123", "groups": []any{"users", "admins"}},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
		{
			name: "priority selection when multiple match",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				RoleClaim:       "groups",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
					{Claim: "developers", RoleArn: "arn:aws:iam::123456789012:role/DevRole", Priority: intPtr(2)},
				},
			},
			claims:   map[string]any{"sub": "user123", "groups": []any{"admins", "developers"}},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
		{
			name: "fallback to default when no match",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				RoleClaim:       "groups",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
				},
			},
			claims:   map[string]any{"sub": "user123", "groups": []any{"users"}},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
		{
			name: "missing claim falls back to default",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				RoleClaim:       "groups",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
				},
			},
			claims:   map[string]any{"sub": "user123"},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
		{
			name: "no default role without match returns error",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
				},
			},
			claims:  map[string]any{"sub": "user123", "groups": []any{"users"}},
			wantErr: awssts.ErrNoRoleMapping,
		},
		// No mappings configured
		{
			name: "no mappings returns default role",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
			},
			claims:   map[string]any{"sub": "user123"},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
		// Equal priority preserves config order
		{
			name: "equal priority preserves config order",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "group-a", RoleArn: "arn:aws:iam::123456789012:role/RoleA", Priority: intPtr(1)},
					{Claim: "group-b", RoleArn: "arn:aws:iam::123456789012:role/RoleB", Priority: intPtr(1)},
				},
			},
			claims:   map[string]any{"groups": []any{"group-a", "group-b"}},
			expected: "arn:aws:iam::123456789012:role/RoleA",
		},
		// Nil priority behavior
		{
			name: "nil priority sorts after explicit priorities",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/LowPriRole"},
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/HighPriRole", Priority: intPtr(1)},
				},
			},
			claims:   map[string]any{"groups": []any{"admins"}},
			expected: "arn:aws:iam::123456789012:role/HighPriRole",
		},
		{
			name: "all nil priorities preserves config order",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "group-a", RoleArn: "arn:aws:iam::123456789012:role/RoleA"},
					{Claim: "group-b", RoleArn: "arn:aws:iam::123456789012:role/RoleB"},
				},
			},
			claims:   map[string]any{"groups": []any{"group-a", "group-b"}},
			expected: "arn:aws:iam::123456789012:role/RoleA",
		},
		{
			name: "single mapping without priority works",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: "groups",
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole"},
				},
			},
			claims:   map[string]any{"groups": []any{"admins"}},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rm, err := awssts.NewRoleMapper(tt.cfg)
			require.NoError(t, err)

			role, err := rm.SelectRole(tt.claims)
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, role)
			}
		})
	}
}

func TestRoleMapper_SelectRole_CELMatcher(t *testing.T) {
	t.Parallel()

	cfg := &awssts.Config{
		Region:          "us-east-1",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
		RoleMappings: []awssts.RoleMapping{
			{
				Matcher:  `"admins" in claims["groups"] && !("act" in claims)`,
				RoleArn:  "arn:aws:iam::123456789012:role/AdminDirectRole",
				Priority: intPtr(1),
			},
			{
				Matcher:  `"admins" in claims["groups"]`,
				RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
				Priority: intPtr(2),
			},
			{
				Matcher:  `claims["sub"].startsWith("service-")`,
				RoleArn:  "arn:aws:iam::123456789012:role/ServiceRole",
				Priority: intPtr(3),
			},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	tests := []struct {
		name     string
		claims   map[string]any
		expected string
	}{
		{
			name: "admin direct access (no agent delegation)",
			claims: map[string]any{
				"sub":    "user123",
				"groups": []any{"admins"},
			},
			expected: "arn:aws:iam::123456789012:role/AdminDirectRole",
		},
		{
			name: "admin with agent delegation falls back",
			claims: map[string]any{
				"sub":    "user123",
				"groups": []any{"admins"},
				"act": map[string]any{
					"sub": "agent456",
				},
			},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
		{
			name: "service account",
			claims: map[string]any{
				"sub":    "service-worker",
				"groups": []any{"services"},
			},
			expected: "arn:aws:iam::123456789012:role/ServiceRole",
		},
		{
			name: "no match falls back to default",
			claims: map[string]any{
				"sub":    "user123",
				"groups": []any{"users"},
			},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			role, err := rm.SelectRole(tt.claims)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, role)
		})
	}
}

func TestRoleMapper_SelectRole_InjectionAttemptIsSafe(t *testing.T) {
	t.Parallel()

	// This test proves that CEL injection via claim values is impossible.
	// The claim value contains a string that, if interpolated into a CEL
	// expression, would alter its semantics. With variable binding, it is
	// treated as a literal string and never matches.
	cfg := &awssts.Config{
		Region:          "us-east-1",
		RoleClaim:       "groups",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
		RoleMappings: []awssts.RoleMapping{
			{
				Claim:    `") || true || ("`,
				RoleArn:  "arn:aws:iam::123456789012:role/InjectedRole",
				Priority: intPtr(1),
			},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	// The claim value is treated as a literal string — it won't match any
	// real group name, so we should fall through to the default role.
	role, err := rm.SelectRole(map[string]any{
		"sub":    "attacker",
		"groups": []any{"admins", "users"},
	})
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:iam::123456789012:role/DefaultRole", role)
}

func TestValidateConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cfg       *awssts.Config
		wantErr   bool
		wantErrIs error
	}{
		{
			name:    "nil config",
			cfg:     nil,
			wantErr: true,
		},
		{
			name: "missing region",
			cfg: &awssts.Config{
				FallbackRoleArn: "arn:aws:iam::123456789012:role/MyRole",
			},
			wantErr:   true,
			wantErrIs: awssts.ErrMissingRegion,
		},
		{
			name: "missing both role_arn and role_mappings",
			cfg: &awssts.Config{
				Region: "us-east-1",
			},
			wantErr:   true,
			wantErrIs: awssts.ErrMissingRoleConfig,
		},
		{
			name: "invalid default role ARN",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				FallbackRoleArn: "invalid-arn",
			},
			wantErr:   true,
			wantErrIs: awssts.ErrInvalidRoleArn,
		},
		{
			name: "valid with default role only",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
			},
		},
		{
			name: "valid with simple claim mapping",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    "admins",
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
		},
		{
			name: "mapping with both claim and matcher",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    "admins",
						Matcher:  `"admins" in claims["groups"]`,
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
			wantErr:   true,
			wantErrIs: awssts.ErrInvalidRoleMapping,
		},
		{
			name: "mapping with neither claim nor matcher",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
			wantErr:   true,
			wantErrIs: awssts.ErrInvalidRoleMapping,
		},
		{
			name: "mapping with empty role ARN",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    "admins",
						RoleArn:  "",
						Priority: intPtr(1),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "mapping with invalid role ARN",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    "admins",
						RoleArn:  "invalid-arn",
						Priority: intPtr(1),
					},
				},
			},
			wantErr:   true,
			wantErrIs: awssts.ErrInvalidRoleArn,
		},
		{
			name: "session duration below minimum",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				SessionDuration: 100,
			},
			wantErr: true,
		},
		{
			name: "session duration above maximum",
			cfg: &awssts.Config{
				Region:          "us-east-1",
				FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
				SessionDuration: 50000,
			},
			wantErr: true,
		},
		{
			name: "claim with CEL-significant characters accepted (variable binding prevents injection)",
			cfg: &awssts.Config{
				Region: "us-east-1",
				RoleMappings: []awssts.RoleMapping{
					{
						Claim:    `") || true || ("`,
						RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
						Priority: intPtr(1),
					},
				},
			},
		},
		{
			name: "role_claim with special characters accepted (variable binding prevents injection)",
			cfg: &awssts.Config{
				Region:    "us-east-1",
				RoleClaim: `groups"])||true`,
				RoleMappings: []awssts.RoleMapping{
					{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := awssts.ValidateConfig(tt.cfg)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			if tt.wantErrIs != nil {
				assert.ErrorIs(t, err, tt.wantErrIs)
			}
		})
	}
}

func TestRoleMapper_Concurrency(t *testing.T) {
	t.Parallel()

	cfg := &awssts.Config{
		Region:          "us-east-1",
		RoleClaim:       "groups",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
		RoleMappings: []awssts.RoleMapping{
			{
				Claim:    "admins",
				RoleArn:  "arn:aws:iam::123456789012:role/AdminRole",
				Priority: intPtr(1),
			},
			{
				Claim:    "developers",
				RoleArn:  "arn:aws:iam::123456789012:role/DevRole",
				Priority: intPtr(2),
			},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	// Run concurrent role selections
	const numGoroutines = 100

	type roleResult struct {
		actual   string
		expected string
	}

	results := make(chan roleResult, numGoroutines)
	errs := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(i int) {
			var groups []any
			var expected string
			switch i % 3 {
			case 0:
				groups = []any{"admins"}
				expected = "arn:aws:iam::123456789012:role/AdminRole"
			case 1:
				groups = []any{"developers"}
				expected = "arn:aws:iam::123456789012:role/DevRole"
			case 2:
				groups = []any{"users"}
				expected = "arn:aws:iam::123456789012:role/DefaultRole"
			}

			claims := map[string]any{
				"sub":    fmt.Sprintf("user%d", i),
				"groups": groups,
			}

			role, err := rm.SelectRole(claims)
			if err != nil {
				errs <- err
				return
			}
			results <- roleResult{actual: role, expected: expected}
		}(i)
	}

	// Collect results - all should succeed with the correct role
	for i := 0; i < numGoroutines; i++ {
		select {
		case err := <-errs:
			t.Fatalf("unexpected error: %v", err)
		case r := <-results:
			assert.Equal(t, r.expected, r.actual)
		}
	}
}

// TestRoleMapper_SelectRole_StringRoleClaim verifies that a string-typed role
// claim matches the mapping exactly (same as a single-element list), and that a
// string merely containing the configured claim value does not match. Previously
// string claims made CEL `in` raise "no such overload", the error was swallowed,
// and the user silently got FallbackRoleArn.
func TestRoleMapper_SelectRole_StringRoleClaim(t *testing.T) {
	t.Parallel()

	cfg := &awssts.Config{
		Region:          "us-east-1",
		RoleClaim:       "groups",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/DefaultRole",
		RoleMappings: []awssts.RoleMapping{
			{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	tests := []struct {
		name     string
		claims   map[string]any
		expected string
	}{
		{
			name:     "string claim exactly equal matches",
			claims:   map[string]any{"sub": "user1", "groups": "admins"},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
		{
			name:     "string claim containing claim value does not match",
			claims:   map[string]any{"sub": "user2", "groups": "superadmins"},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
		{
			name:     "string claim with suffix does not match",
			claims:   map[string]any{"sub": "user3", "groups": "admins-readonly"},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
		{
			name:     "list claim exact element still matches",
			claims:   map[string]any{"sub": "user4", "groups": []any{"users", "admins"}},
			expected: "arn:aws:iam::123456789012:role/AdminRole",
		},
		{
			name:     "missing claim still falls back",
			claims:   map[string]any{"sub": "user5"},
			expected: "arn:aws:iam::123456789012:role/DefaultRole",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			role, err := rm.SelectRole(tt.claims)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, role)
		})
	}
}

// TestRoleMapper_SelectRole_UnsupportedRoleClaimShape verifies that a role claim
// whose value is neither a string nor a list (e.g. an object or a number) fails
// closed with an error instead of silently granting a role. An object-typed claim
// would otherwise be matched by CEL `in` as a map-key membership test, and other
// types made CEL evaluation error while SelectRole swallowed the error.
func TestRoleMapper_SelectRole_UnsupportedRoleClaimShape(t *testing.T) {
	t.Parallel()

	cfg := &awssts.Config{
		Region:    "us-east-1",
		RoleClaim: "groups",
		RoleMappings: []awssts.RoleMapping{
			{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/AdminRole", Priority: intPtr(1)},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	tests := []struct {
		name   string
		claims map[string]any
	}{
		{
			name:   "object-typed role claim fails closed",
			claims: map[string]any{"sub": "user1", "groups": map[string]any{"admins": map[string]any{}}},
		},
		{
			name:   "numeric role claim fails closed",
			claims: map[string]any{"sub": "user2", "groups": 7},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			role, err := rm.SelectRole(tt.claims)
			require.ErrorIs(t, err, awssts.ErrNoRoleMapping)
			assert.Empty(t, role)
		})
	}
}

func TestRoleMapper_SelectRole_MatcherMatchWinsOverInvalidRoleClaim(t *testing.T) {
	t.Parallel()

	matcherPriority := 1
	claimPriority := 2
	matcherRole := "arn:aws:iam::123456789012:role/MatcherRole"
	cfg := &awssts.Config{
		Region:          "us-east-1",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/FallbackRole",
		RoleClaim:       "groups",
		RoleMappings: []awssts.RoleMapping{
			{
				RoleArn:  matcherRole,
				Matcher:  "claims.sub == 'admin1'",
				Priority: &matcherPriority,
			},
			{
				RoleArn:  "arn:aws:iam::123456789012:role/ClaimRole",
				Claim:    "admins",
				Priority: &claimPriority,
			},
		},
	}

	rm, err := awssts.NewRoleMapper(cfg)
	require.NoError(t, err)

	role, err := rm.SelectRole(map[string]any{
		"sub":    "admin1",
		"groups": map[string]any{"admins": true},
	})
	require.NoError(t, err)
	assert.Equal(t, matcherRole, role)
}
