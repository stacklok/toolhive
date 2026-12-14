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

// TestWithReservedToolNames verifies a backend tool with a reserved name is
// still listed and routed, under every conflict strategy, so a composite step
// can reach it and the core can decide whether a composite shadows it. The
// aggregator reports the reserved names on the view.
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
			want:     []string{"github_deploy", "github_search"},
		},
		{
			name: "priority strategy",
			cfg:  priorityCfg,
			be: signInBackends{tools: map[string][]string{
				"github": {"deploy", "search"},
				"other":  {"deploy", "list"},
			}},
			reserved: []string{"deploy"},
			want:     []string{"deploy", "list", "search"},
		},
		{
			name:     "manual strategy",
			cfg:      manualCfg,
			be:       signInBackends{tools: map[string][]string{"github": {"deploy", "search"}}},
			reserved: []string{"deploy"},
			want:     []string{"deploy", "search"},
		},
		{
			name:     "no reserved names",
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
			for _, name := range tt.want {
				assert.Contains(t, got.RoutingTable.Tools, name)
			}
			assert.Len(t, got.ReservedToolNames, len(tt.reserved))
			for _, name := range tt.reserved {
				assert.Contains(t, got.ReservedToolNames, name)
			}
		})
	}
}
