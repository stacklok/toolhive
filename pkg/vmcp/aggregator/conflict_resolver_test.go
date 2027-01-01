// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

func TestPrefixConflictResolver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		prefixFormat   string
		toolsByBackend map[string][]vmcp.Tool
		wantCount      int
		checkNames     map[string]string // resolved name -> expected backend ID
	}{
		{
			name:         "default prefix format with conflicts",
			prefixFormat: "{workload}_",
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "create_issue", Description: "Create GitHub issue"},
					{Name: "list_issues", Description: "List GitHub issues"},
				},
				"jira": {
					{Name: "create_issue", Description: "Create Jira issue"},
					{Name: "list_projects", Description: "List Jira projects"},
				},
			},
			wantCount: 4,
			checkNames: map[string]string{
				"github_create_issue": "github",
				"github_list_issues":  "github",
				"jira_create_issue":   "jira",
				"jira_list_projects":  "jira",
			},
		},
		{
			name:         "dot separator prefix",
			prefixFormat: "{workload}.",
			toolsByBackend: map[string][]vmcp.Tool{
				"backend1": {
					{Name: "tool1", Description: "Tool 1"},
				},
				"backend2": {
					{Name: "tool1", Description: "Tool 1 from backend2"},
				},
			},
			wantCount: 2,
			checkNames: map[string]string{
				"backend1.tool1": "backend1",
				"backend2.tool1": "backend2",
			},
		},
		{
			name:         "no conflicts",
			prefixFormat: "{workload}_",
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "create_pr", Description: "Create PR"},
				},
				"jira": {
					{Name: "create_ticket", Description: "Create ticket"},
				},
			},
			wantCount: 2,
			checkNames: map[string]string{
				"github_create_pr":   "github",
				"jira_create_ticket": "jira",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			resolver := NewPrefixConflictResolver(tt.prefixFormat)
			resolved, err := resolver.ResolveToolConflicts(context.Background(), tt.toolsByBackend)

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(resolved) != tt.wantCount {
				t.Errorf("got %d resolved tools, want %d", len(resolved), tt.wantCount)
			}

			for resolvedName, expectedBackendID := range tt.checkNames {
				tool, exists := resolved[resolvedName]
				if !exists {
					t.Errorf("expected tool %q not found in resolved tools", resolvedName)
					continue
				}

				if tool.BackendID != expectedBackendID {
					t.Errorf("tool %q has backend %q, want %q", resolvedName, tool.BackendID, expectedBackendID)
				}

				if tool.ConflictResolutionApplied != vmcp.ConflictStrategyPrefix {
					t.Errorf("tool %q has wrong strategy %q, want %q", resolvedName, tool.ConflictResolutionApplied, vmcp.ConflictStrategyPrefix)
				}
			}
		})
	}
}

func TestPriorityConflictResolver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		priorityOrder  []string
		toolsByBackend map[string][]vmcp.Tool
		wantCount      int
		wantWinners    map[string]string // tool name -> expected backend ID
		wantMissing    []string          // tool names that must not be advertised
		wantErr        bool
	}{
		{
			name:          "basic priority resolution",
			priorityOrder: []string{"github", "jira"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "create_issue", Description: "GitHub issue"},
					{Name: "list_repos", Description: "List repos"},
				},
				"jira": {
					{Name: "create_issue", Description: "Jira issue"},
					{Name: "list_projects", Description: "List projects"},
				},
			},
			wantCount: 3,
			wantWinners: map[string]string{
				"create_issue":  "github", // github wins
				"list_repos":    "github",
				"list_projects": "jira",
			},
		},
		{
			name:          "three-way conflict",
			priorityOrder: []string{"primary", "secondary", "tertiary"},
			toolsByBackend: map[string][]vmcp.Tool{
				"primary": {
					{Name: "shared_tool", Description: "Primary version"},
				},
				"secondary": {
					{Name: "shared_tool", Description: "Secondary version"},
				},
				"tertiary": {
					{Name: "shared_tool", Description: "Tertiary version"},
				},
			},
			wantCount: 1,
			wantWinners: map[string]string{
				"shared_tool": "primary",
			},
		},
		{
			name:          "backends not in priority list are skipped",
			priorityOrder: []string{"github"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "tool1", Description: "GitHub tool"},
				},
				"unknown_backend": {
					{Name: "tool2", Description: "Unknown tool"},
				},
			},
			wantCount: 2, // Both tools included (no conflict)
			wantWinners: map[string]string{
				"tool1": "github",
				"tool2": "unknown_backend",
			},
		},
		{
			name:          "unlisted backends with conflict are dropped",
			priorityOrder: []string{"github"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "create_issue", Description: "GitHub issue"},
				},
				"slack": {
					{Name: "send_message", Description: "Slack message"},
				},
				"teams": {
					{Name: "send_message", Description: "Teams message"},
				},
			},
			wantCount: 1, // Conflicting unrankable tools are dropped
			wantWinners: map[string]string{
				"create_issue": "github", // In priority list, no conflict
			},
		},
		{
			name:          "mixed listed and unlisted conflict drops all candidates",
			priorityOrder: []string{"github"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "deploy", Description: "GitHub deploy"},
				},
				"prod": {
					{Name: "deploy", Description: "Production deploy"},
				},
			},
			wantCount:   0,
			wantWinners: map[string]string{},
			wantMissing: []string{"deploy", "github_deploy", "prod_deploy"},
		},
		{
			name:          "three-way mixed conflict drops all candidates",
			priorityOrder: []string{"github", "staging"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "deploy", Description: "GitHub deploy"},
				},
				"staging": {
					{Name: "deploy", Description: "Staging deploy"},
				},
				"prod": {
					{Name: "deploy", Description: "Production deploy"},
				},
			},
			wantCount:   0,
			wantWinners: map[string]string{},
			wantMissing: []string{"deploy", "github_deploy", "staging_deploy", "prod_deploy"},
		},
		{
			name:          "dropped conflict preserves literal prefixed tool from another backend",
			priorityOrder: []string{"github"},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {
					{Name: "deploy", Description: "GitHub deploy"},
				},
				"prod": {
					{Name: "deploy", Description: "Production deploy"},
				},
				"third": {
					{Name: "github_deploy", Description: "Literal prefixed tool"},
				},
			},
			wantCount: 1,
			wantWinners: map[string]string{
				"github_deploy": "third",
			},
			wantMissing: []string{"deploy", "prod_deploy"},
		},
		{
			name:          "empty priority order",
			priorityOrder: []string{},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{Name: "tool1"}},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			resolver, err := NewPriorityConflictResolver(tt.priorityOrder)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error creating resolver: %v", err)
			}

			resolved, err := resolver.ResolveToolConflicts(context.Background(), tt.toolsByBackend)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(resolved) != tt.wantCount {
				t.Errorf("got %d resolved tools, want %d", len(resolved), tt.wantCount)
			}

			for toolName, expectedBackendID := range tt.wantWinners {
				tool, exists := resolved[toolName]
				if !exists {
					t.Errorf("expected tool %q not found", toolName)
					continue
				}

				if tool.BackendID != expectedBackendID {
					t.Errorf("tool %q from %q, want %q", toolName, tool.BackendID, expectedBackendID)
				}

				if tool.ConflictResolutionApplied != vmcp.ConflictStrategyPriority {
					t.Errorf("tool %q has wrong strategy %q, want %q", toolName, tool.ConflictResolutionApplied, vmcp.ConflictStrategyPriority)
				}
			}

			for _, toolName := range tt.wantMissing {
				if _, exists := resolved[toolName]; exists {
					t.Errorf("tool %q should have been dropped", toolName)
				}
			}
		})
	}
}

func TestManualConflictResolver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		workloadConfigs []*config.WorkloadToolConfig
		toolsByBackend  map[string][]vmcp.Tool
		wantCount       int
		wantNames       []string                         // Expected resolved names
		wantAnnotations map[string]*vmcp.ToolAnnotations // tool name -> expected annotations (optional)
		wantErr         bool
		errContains     string
	}{
		{
			name: "all conflicts resolved with overrides",
			workloadConfigs: []*config.WorkloadToolConfig{
				{
					Workload: "github",
					Overrides: map[string]*config.ToolOverride{
						"create_issue": {Name: "gh_create_issue"},
					},
				},
				{
					Workload: "jira",
					Overrides: map[string]*config.ToolOverride{
						"create_issue": {Name: "jira_create_issue"},
					},
				},
			},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{Name: "create_issue", Description: "GitHub"}},
				"jira":   {{Name: "create_issue", Description: "Jira"}},
			},
			wantCount: 2,
			wantNames: []string{"gh_create_issue", "jira_create_issue"},
		},
		{
			name: "unresolved conflict fails validation",
			workloadConfigs: []*config.WorkloadToolConfig{
				{
					Workload: "github",
					Overrides: map[string]*config.ToolOverride{
						"create_issue": {Name: "gh_create_issue"},
					},
				},
				// jira has no override for create_issue
				{
					Workload: "jira",
				},
			},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{Name: "create_issue"}},
				"jira":   {{Name: "create_issue"}},
			},
			wantErr:     true,
			errContains: "unresolved tool name conflicts",
		},
		{
			name: "no conflicts - no overrides needed",
			workloadConfigs: []*config.WorkloadToolConfig{
				{Workload: "github"},
				{Workload: "jira"},
			},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{Name: "create_pr"}},
				"jira":   {{Name: "create_ticket"}},
			},
			wantCount: 2,
			wantNames: []string{"create_pr", "create_ticket"},
		},
		{
			name: "override description only",
			workloadConfigs: []*config.WorkloadToolConfig{
				{
					Workload: "github",
					Overrides: map[string]*config.ToolOverride{
						"create_pr": {Description: "Updated description"},
					},
				},
			},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{Name: "create_pr", Description: "Original"}},
			},
			wantCount: 1,
			wantNames: []string{"create_pr"},
		},
		{
			name: "annotation override applied in manual conflict resolution",
			workloadConfigs: []*config.WorkloadToolConfig{
				{
					Workload: "github",
					Overrides: map[string]*config.ToolOverride{
						"create_issue": {
							Name: "gh_create_issue",
							Annotations: &config.ToolAnnotationsOverride{
								Title:        stringPtr("GitHub Issue Creator"),
								ReadOnlyHint: boolPtr(false),
							},
						},
					},
				},
				{
					Workload: "jira",
					Overrides: map[string]*config.ToolOverride{
						"create_issue": {
							Name: "jira_create_issue",
							Annotations: &config.ToolAnnotationsOverride{
								DestructiveHint: boolPtr(true),
							},
						},
					},
				},
			},
			toolsByBackend: map[string][]vmcp.Tool{
				"github": {{
					Name:        "create_issue",
					Description: "GitHub issue",
					Annotations: &vmcp.ToolAnnotations{
						Title:        "Original GH",
						ReadOnlyHint: boolPtr(true),
					},
				}},
				"jira": {{
					Name:        "create_issue",
					Description: "Jira issue",
					Annotations: &vmcp.ToolAnnotations{
						Title:           "Original Jira",
						DestructiveHint: boolPtr(false),
					},
				}},
			},
			wantCount: 2,
			wantNames: []string{"gh_create_issue", "jira_create_issue"},
			wantAnnotations: map[string]*vmcp.ToolAnnotations{
				"gh_create_issue": {
					Title:        "GitHub Issue Creator",
					ReadOnlyHint: boolPtr(false),
				},
				"jira_create_issue": {
					Title:           "Original Jira",
					DestructiveHint: boolPtr(true),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			resolver, err := NewManualConflictResolver(tt.workloadConfigs)
			if err != nil {
				t.Fatalf("unexpected error creating resolver: %v", err)
			}

			resolved, err := resolver.ResolveToolConflicts(context.Background(), tt.toolsByBackend)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.errContains)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(resolved) != tt.wantCount {
				t.Errorf("got %d resolved tools, want %d", len(resolved), tt.wantCount)
			}

			for _, name := range tt.wantNames {
				if _, exists := resolved[name]; !exists {
					t.Errorf("expected tool %q not found", name)
				}
			}

			// Verify annotations if specified
			for toolName, wantAnnotations := range tt.wantAnnotations {
				tool, exists := resolved[toolName]
				if !exists {
					t.Errorf("expected tool %q not found for annotation check", toolName)
					continue
				}
				if wantAnnotations == nil {
					if tool.Annotations != nil {
						t.Errorf("tool %q: expected nil annotations, got %+v", toolName, tool.Annotations)
					}
					continue
				}
				if tool.Annotations == nil {
					t.Fatalf("tool %q: expected non-nil annotations", toolName)
				}
				if tool.Annotations.Title != wantAnnotations.Title {
					t.Errorf("tool %q: title = %q, want %q", toolName, tool.Annotations.Title, wantAnnotations.Title)
				}
				if !equalBoolPtr(tool.Annotations.ReadOnlyHint, wantAnnotations.ReadOnlyHint) {
					t.Errorf("tool %q: readOnlyHint mismatch", toolName)
				}
				if !equalBoolPtr(tool.Annotations.DestructiveHint, wantAnnotations.DestructiveHint) {
					t.Errorf("tool %q: destructiveHint mismatch", toolName)
				}
				if !equalBoolPtr(tool.Annotations.IdempotentHint, wantAnnotations.IdempotentHint) {
					t.Errorf("tool %q: idempotentHint mismatch", toolName)
				}
				if !equalBoolPtr(tool.Annotations.OpenWorldHint, wantAnnotations.OpenWorldHint) {
					t.Errorf("tool %q: openWorldHint mismatch", toolName)
				}
			}
		})
	}
}

// equalBoolPtr compares two *bool values for equality.
func equalBoolPtr(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func TestNewConflictResolver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		config  *config.AggregationConfig
		wantErr bool
	}{
		{
			name: "prefix strategy",
			config: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &config.ConflictResolutionConfig{
					PrefixFormat: "{workload}_",
				},
			},
		},
		{
			name: "priority strategy",
			config: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
				ConflictResolutionConfig: &config.ConflictResolutionConfig{
					PriorityOrder: []string{"backend1", "backend2"},
				},
			},
		},
		{
			name: "manual strategy",
			config: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyManual,
				Tools: []*config.WorkloadToolConfig{
					{Workload: "github"},
				},
			},
		},
		{
			name: "priority without priority order fails",
			config: &config.AggregationConfig{
				ConflictResolution: vmcp.ConflictStrategyPriority,
			},
			wantErr: true,
		},
		{
			name:   "nil config defaults to prefix",
			config: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			resolver, err := NewConflictResolver(tt.config)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if resolver == nil {
				t.Fatal("got nil resolver")
			}
		})
	}
}

func TestConflictResolvers_PreserveToolMeta(t *testing.T) {
	t.Parallel()

	metaGH := map[string]any{"io.example/activityTitle": "from github"}
	metaJira := map[string]any{"io.example/activityTitle": "from jira"}
	toolsByBackend := map[string][]vmcp.Tool{
		"github": {
			{Name: "create_issue", Description: "GH", BackendID: "github", Meta: metaGH},
			{Name: "unique_gh", BackendID: "github", Meta: metaGH},
		},
		"jira": {
			{Name: "create_issue", Description: "Jira", BackendID: "jira", Meta: metaJira},
		},
	}

	t.Run("prefix", func(t *testing.T) {
		t.Parallel()
		resolver := NewPrefixConflictResolver("{workload}_")
		resolved, err := resolver.ResolveToolConflicts(context.Background(), toolsByBackend)
		require.NoError(t, err)
		assert.Equal(t, metaGH, resolved["github_create_issue"].Meta)
		assert.Equal(t, metaJira, resolved["jira_create_issue"].Meta)
	})

	t.Run("priority", func(t *testing.T) {
		t.Parallel()
		resolver, err := NewPriorityConflictResolver([]string{"github", "jira"})
		require.NoError(t, err)
		resolved, err := resolver.ResolveToolConflicts(context.Background(), toolsByBackend)
		require.NoError(t, err)
		assert.Equal(t, metaGH, resolved["create_issue"].Meta, "winner's Meta must survive collisions")
		assert.Equal(t, metaGH, resolved["unique_gh"].Meta)
	})

	t.Run("manual", func(t *testing.T) {
		t.Parallel()
		resolver, err := NewManualConflictResolver(nil)
		require.NoError(t, err)
		noConflict := map[string][]vmcp.Tool{
			"github": {{Name: "unique_gh", BackendID: "github", Meta: metaGH}},
		}
		resolved, err := resolver.ResolveToolConflicts(context.Background(), noConflict)
		require.NoError(t, err)
		assert.Equal(t, metaGH, resolved["unique_gh"].Meta)
	})
}
