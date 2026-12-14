// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package workloads

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolveNameConflicts(t *testing.T) {
	t.Parallel()

	server := func(n string) TypedWorkload { return TypedWorkload{Name: n, Type: WorkloadTypeMCPServer} }
	proxy := func(n string) TypedWorkload { return TypedWorkload{Name: n, Type: WorkloadTypeMCPRemoteProxy} }
	entry := func(n string) TypedWorkload { return TypedWorkload{Name: n, Type: WorkloadTypeMCPServerEntry} }

	tests := []struct {
		name          string
		in            []TypedWorkload
		wantKept      []TypedWorkload
		wantConflicts []NameConflict
	}{
		{
			name:     "distinct names are all kept",
			in:       []TypedWorkload{server("a"), proxy("b"), entry("c")},
			wantKept: []TypedWorkload{server("a"), proxy("b"), entry("c")},
		},
		{
			name:     "MCPServer wins over MCPRemoteProxy and MCPServerEntry",
			in:       []TypedWorkload{server("x"), proxy("x"), entry("x")},
			wantKept: []TypedWorkload{server("x")},
			wantConflicts: []NameConflict{
				{Name: "x", Kept: WorkloadTypeMCPServer, Skipped: WorkloadTypeMCPRemoteProxy},
				{Name: "x", Kept: WorkloadTypeMCPServer, Skipped: WorkloadTypeMCPServerEntry},
			},
		},
		{
			name:     "MCPRemoteProxy wins over MCPServerEntry regardless of input order",
			in:       []TypedWorkload{entry("x"), proxy("x")},
			wantKept: []TypedWorkload{proxy("x")},
			wantConflicts: []NameConflict{
				{Name: "x", Kept: WorkloadTypeMCPRemoteProxy, Skipped: WorkloadTypeMCPServerEntry},
			},
		},
		{
			name:     "conflicts are sorted by name and kept order follows input",
			in:       []TypedWorkload{entry("b"), server("z"), server("b"), entry("a"), proxy("a")},
			wantKept: []TypedWorkload{server("z"), server("b"), proxy("a")},
			wantConflicts: []NameConflict{
				{Name: "a", Kept: WorkloadTypeMCPRemoteProxy, Skipped: WorkloadTypeMCPServerEntry},
				{Name: "b", Kept: WorkloadTypeMCPServer, Skipped: WorkloadTypeMCPServerEntry},
			},
		},
		{
			name:     "empty input",
			in:       nil,
			wantKept: []TypedWorkload{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			kept, conflicts := ResolveNameConflicts(tt.in)
			assert.Equal(t, tt.wantKept, kept)
			assert.Equal(t, tt.wantConflicts, conflicts)
		})
	}
}
