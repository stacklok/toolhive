// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

// TestWithReservedToolNames verifies a backend tool resolved to a reserved name
// is neither listed nor routed, under every conflict strategy, while the
// backend's other tools are unaffected.
func TestWithReservedToolNames(t *testing.T) {
	t.Parallel()

	priorityCfg := &config.AggregationConfig{
		ConflictResolution: vmcp.ConflictStrategyPriority,
		ConflictResolutionConfig: &config.ConflictResolutionConfig{
			PriorityOrder: []string{"github", "other"},
		},
	}
	manualCfg := &config.AggregationConfig{ConflictResolution: vmcp.ConflictStrategyManual}

	tests := []struct {
		name     string
		cfg      *config.AggregationConfig
		be       signInBackends
		reserved []string
		want     []string
	}{
		{
			name:     "prefix strategy",
			cfg:      prefixCfg(""),
			be:       signInBackends{tools: map[string][]string{"github": {"deploy", "search"}}},
			reserved: []string{"github_deploy"},
			want:     []string{"github_search"},
		},
		{
			name: "priority strategy drops the winner of a conflict",
			cfg:  priorityCfg,
			be: signInBackends{tools: map[string][]string{
				"github": {"deploy", "search"},
				"other":  {"deploy", "list"},
			}},
			reserved: []string{"deploy"},
			want:     []string{"list", "search"},
		},
		{
			name:     "manual strategy",
			cfg:      manualCfg,
			be:       signInBackends{tools: map[string][]string{"github": {"deploy", "search"}}},
			reserved: []string{"deploy"},
			want:     []string{"search"},
		},
		{
			name:     "no reserved names leaves every tool",
			cfg:      manualCfg,
			be:       signInBackends{tools: map[string][]string{"github": {"deploy", "search"}}},
			reserved: nil,
			want:     []string{"deploy", "search"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateSignIn(t, tt.cfg, tt.be, WithReservedToolNames(tt.reserved...))

			names := toolNames(got)
			slices.Sort(names)
			assert.Equal(t, tt.want, names)
			for _, name := range tt.reserved {
				assert.NotContains(t, got.RoutingTable.Tools, name)
			}
		})
	}
}
