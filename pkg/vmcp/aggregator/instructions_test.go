// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/mocks"
)

// TestDefaultAggregator_BackendInstructions verifies that an aggregation keys
// the instructions of each backend by its ID, and has no entry for a backend
// that sends none or whose query fails.
func TestDefaultAggregator_BackendInstructions(t *testing.T) {
	t.Parallel()

	const failing = "failing"
	tests := []struct {
		name string
		// instructions maps the ID of a backend to what it sends.
		instructions map[string]string
		want         map[string]string
	}{
		{
			name:         "some backends send instructions",
			instructions: map[string]string{"git": "Use git.", "jira": "Use jira.", "silent": "", failing: "never read"},
			want:         map[string]string{"git": "Use git.", "jira": "Use jira."},
		},
		{name: "no backend sends instructions", instructions: map[string]string{"silent": ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var backends []vmcp.Backend
			for id := range tt.instructions {
				backends = append(backends, newTestBackend(id, withBackendName("name of "+id)))
			}
			backendClient := mocks.NewMockBackendClient(gomock.NewController(t))
			backendClient.EXPECT().ListCapabilities(gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, target *vmcp.BackendTarget) (*vmcp.CapabilityList, error) {
					if target.WorkloadID == failing {
						return nil, errors.New("unreachable")
					}
					list := newTestCapabilityList(withTools(newTestTool("tool-"+target.WorkloadID, target.WorkloadID)))
					list.Instructions = tt.instructions[target.WorkloadID]
					return list, nil
				}).Times(len(backends))

			view, err := NewDefaultAggregator(backendClient, nil, nil, nil).AggregateCapabilities(t.Context(), backends)
			require.NoError(t, err)
			assert.Equal(t, tt.want, view.BackendInstructions)
		})
	}
}
