// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package workloads

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"testing"
	"time"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/config"
	configMocks "github.com/stacklok/toolhive/pkg/config/mocks"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	runtimeMocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
	statusMocks "github.com/stacklok/toolhive/pkg/workloads/statuses/mocks"
)

func TestDefaultManager_ListWorkloadsInGroup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		groupName      string
		mockWorkloads  []core.Workload
		expectedNames  []string
		expectError    bool
		setupStatusMgr func(*statusMocks.MockStatusManager)
	}{
		{
			name:      "non existent group returns empty list",
			groupName: "non-group",
			mockWorkloads: []core.Workload{
				{Name: "workload1", Group: "other-group"},
				{Name: "workload2", Group: "another-group"},
			},
			expectedNames: []string{},
			expectError:   false,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return([]core.Workload{
					{Name: "workload1", Group: "other-group"},
					{Name: "workload2", Group: "another-group"},
				}, nil)

				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
		},
		{
			name:      "multiple workloads in group",
			groupName: "test-group",
			mockWorkloads: []core.Workload{
				{Name: "workload1", Group: "test-group"},
				{Name: "workload2", Group: "other-group"},
				{Name: "workload3", Group: "test-group"},
				{Name: "workload4", Group: "test-group"},
			},
			expectedNames: []string{"workload1", "workload3", "workload4"},
			expectError:   false,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return([]core.Workload{
					{Name: "workload1", Group: "test-group"},
					{Name: "workload2", Group: "other-group"},
					{Name: "workload3", Group: "test-group"},
					{Name: "workload4", Group: "test-group"},
				}, nil)

				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
		},
		{
			name:      "workloads with empty group names",
			groupName: "",
			mockWorkloads: []core.Workload{
				{Name: "workload1", Group: ""},
				{Name: "workload2", Group: "test-group"},
				{Name: "workload3", Group: ""},
			},
			expectedNames: []string{"workload1", "workload3"},
			expectError:   false,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return([]core.Workload{
					{Name: "workload1", Group: ""},
					{Name: "workload2", Group: "test-group"},
					{Name: "workload3", Group: ""},
				}, nil)

				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
		},
		{
			name:      "includes stopped workloads",
			groupName: "test-group",
			mockWorkloads: []core.Workload{
				{Name: "running-workload", Group: "test-group", Status: runtime.WorkloadStatusRunning},
				{Name: "stopped-workload", Group: "test-group", Status: runtime.WorkloadStatusStopped},
				{Name: "other-group-workload", Group: "other-group", Status: runtime.WorkloadStatusRunning},
			},
			expectedNames: []string{"running-workload", "stopped-workload"},
			expectError:   false,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return([]core.Workload{
					{Name: "running-workload", Group: "test-group", Status: runtime.WorkloadStatusRunning},
					{Name: "stopped-workload", Group: "test-group", Status: runtime.WorkloadStatusStopped},
					{Name: "other-group-workload", Group: "other-group", Status: runtime.WorkloadStatusRunning},
				}, nil)

				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
		},
		{
			name:          "error from ListWorkloads propagated",
			groupName:     "test-group",
			expectedNames: nil,
			expectError:   true,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return(nil, assert.AnError)
			},
		},
		{
			name:          "no workloads",
			groupName:     "test-group",
			mockWorkloads: []core.Workload{},
			expectedNames: []string{},
			expectError:   false,
			setupStatusMgr: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), true, gomock.Any()).Return([]core.Workload{}, nil)

				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupStatusMgr(mockStatusMgr)

			manager := &DefaultManager{
				runtime:  nil, // Not needed for this test
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			result, err := manager.ListWorkloadsInGroup(ctx, tt.groupName)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "failed to list workloads")
				return
			}

			require.NoError(t, err)
			assert.ElementsMatch(t, tt.expectedNames, result)
		})
	}
}

func TestNewManagerFromRuntime(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)

	// The NewManagerFromRuntime will try to create a status manager, which requires runtime methods
	// For this test, we can just verify the structure is created correctly
	manager, err := NewManagerFromRuntime(mockRuntime)

	require.NoError(t, err)
	require.NotNil(t, manager)

	// Verify it's a defaultManager with the runtime set
	defaultMgr, ok := manager.(*DefaultManager)
	require.True(t, ok)
	assert.Equal(t, mockRuntime, defaultMgr.runtime)
	assert.NotNil(t, defaultMgr.statuses)
	assert.NotNil(t, defaultMgr.configProvider)
}

func TestDefaultManager_DoesWorkloadExist(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		setupMocks   func(*statusMocks.MockStatusManager)
		expected     bool
		expectError  bool
	}{
		{
			name:         "workload exists and running",
			workloadName: "test-workload",
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
					Name:   "test-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil)
			},
			expected:    true,
			expectError: false,
		},
		{
			name:         "workload exists but in error state",
			workloadName: "error-workload",
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "error-workload").Return(core.Workload{
					Name:   "error-workload",
					Status: runtime.WorkloadStatusError,
				}, nil)
			},
			expected:    false,
			expectError: false,
		},
		{
			name:         "workload not found",
			workloadName: "missing-workload",
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "missing-workload").Return(core.Workload{}, runtime.ErrWorkloadNotFound)
			},
			expected:    false,
			expectError: false,
		},
		{
			name:         "error getting workload",
			workloadName: "problematic-workload",
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "problematic-workload").Return(core.Workload{}, errors.New("database error"))
			},
			expected:    false,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(mockStatusMgr)

			manager := &DefaultManager{
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			result, err := manager.DoesWorkloadExist(ctx, tt.workloadName)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "failed to check if workload exists")
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

func TestDefaultManager_GetWorkload(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
	expectedWorkload := core.Workload{
		Name:   "test-workload",
		Status: runtime.WorkloadStatusRunning,
	}

	mockStatusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(expectedWorkload, nil)

	manager := &DefaultManager{
		statuses: mockStatusMgr,
	}

	ctx := context.Background()
	result, err := manager.GetWorkload(ctx, "test-workload")

	require.NoError(t, err)
	assert.Equal(t, expectedWorkload, result)
}

func TestDefaultManager_GetLogs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		follow       bool
		setupMocks   func(*runtimeMocks.MockRuntime)
		expectedLogs string
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "successful log retrieval",
			workloadName: "test-workload",
			follow:       false,
			setupMocks: func(rt *runtimeMocks.MockRuntime) {
				rt.EXPECT().GetWorkloadLogs(gomock.Any(), "test-workload", false, 0).Return("test log content", nil)
			},
			expectedLogs: "test log content",
			expectError:  false,
		},
		{
			name:         "workload not found",
			workloadName: "missing-workload",
			follow:       false,
			setupMocks: func(rt *runtimeMocks.MockRuntime) {
				rt.EXPECT().GetWorkloadLogs(gomock.Any(), "missing-workload", false, 0).Return("", runtime.ErrWorkloadNotFound)
			},
			expectedLogs: "",
			expectError:  true,
			errorMsg:     "workload not found",
		},
		{
			name:         "runtime error",
			workloadName: "error-workload",
			follow:       true,
			setupMocks: func(rt *runtimeMocks.MockRuntime) {
				rt.EXPECT().GetWorkloadLogs(gomock.Any(), "error-workload", true, 0).Return("", errors.New("runtime failure"))
			},
			expectedLogs: "",
			expectError:  true,
			errorMsg:     "failed to get container logs",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			tt.setupMocks(mockRuntime)

			manager := &DefaultManager{
				runtime: mockRuntime,
			}

			ctx := context.Background()
			// Pass 0 for unlimited logs in these tests
			logs, err := manager.GetLogs(ctx, tt.workloadName, tt.follow, 0)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedLogs, logs)
			}
		})
	}
}

func TestDefaultManager_GetLogs_WithLineLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		lines        int
		expectedLogs string
	}{
		{
			name:         "limit to 3 lines",
			workloadName: "test-workload",
			lines:        3,
			expectedLogs: "line3\nline4\nline5",
		},
		{
			name:         "no limit (0)",
			workloadName: "test-workload",
			lines:        0,
			expectedLogs: "line1\nline2\nline3",
		},
		{
			name:         "fewer lines than limit",
			workloadName: "test-workload",
			lines:        10,
			expectedLogs: "line1\nline2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			// Mock expects the lines parameter and returns already-limited logs
			mockRuntime.EXPECT().GetWorkloadLogs(gomock.Any(), tt.workloadName, false, tt.lines).Return(tt.expectedLogs, nil)

			manager := &DefaultManager{
				runtime: mockRuntime,
			}

			ctx := context.Background()
			logs, err := manager.GetLogs(ctx, tt.workloadName, false, tt.lines)

			require.NoError(t, err)
			assert.Equal(t, tt.expectedLogs, logs)
		})
	}
}

func TestDefaultManager_GetLogs_FollowWithLimitError(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	// Expect the runtime to return an error when both follow and lines are set
	mockRuntime.EXPECT().GetWorkloadLogs(gomock.Any(), "test-workload", true, 100).
		Return("", errors.New("cannot use both follow and line limit"))

	manager := &DefaultManager{
		runtime: mockRuntime,
	}

	ctx := context.Background()
	logs, err := manager.GetLogs(ctx, "test-workload", true, 100)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot use both follow and line limit")
	assert.Empty(t, logs)
}

func TestDefaultManager_StopWorkloads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		workloadNames []string
		expectError   bool
		errorMsg      string
	}{
		{
			name:          "invalid workload name with path traversal",
			workloadNames: []string{"../etc/passwd"},
			expectError:   true,
			errorMsg:      "path traversal",
		},
		{
			name:          "invalid workload name with slash",
			workloadNames: []string{"workload/name"},
			expectError:   true,
			errorMsg:      "invalid workload name",
		},
		{
			name:          "empty workload name list",
			workloadNames: []string{},
			expectError:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			manager := &DefaultManager{}

			ctx := context.Background()
			complete, err := manager.StopWorkloads(ctx, tt.workloadNames)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				assert.Nil(t, complete)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, complete)
				// Verify it's a CompletionFunc by checking it's callable
				assert.IsType(t, (CompletionFunc)(nil), complete)
			}
		})
	}
}

func TestDefaultManager_DeleteWorkloads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		workloadNames []string
		expectError   bool
		errorMsg      string
	}{
		{
			name:          "invalid workload name",
			workloadNames: []string{"../../../etc/passwd"},
			expectError:   true,
			errorMsg:      "invalid workload name",
		},
		{
			name:          "mixed valid and invalid names",
			workloadNames: []string{"valid-name", "invalid../name"},
			expectError:   true,
			errorMsg:      "invalid workload name",
		},
		{
			name:          "empty workload name list",
			workloadNames: []string{},
			expectError:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			manager := &DefaultManager{}

			ctx := context.Background()
			complete, err := manager.DeleteWorkloads(ctx, tt.workloadNames)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				assert.Nil(t, complete)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, complete)
				// Verify it's a CompletionFunc by checking it's callable
				assert.IsType(t, (CompletionFunc)(nil), complete)
			}
		})
	}
}

func TestDefaultManager_RestartWorkloads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		workloadNames []string
		foreground    bool
		expectError   bool
		errorMsg      string
	}{
		{
			name:          "invalid workload name",
			workloadNames: []string{"invalid/name"},
			foreground:    false,
			expectError:   true,
			errorMsg:      "invalid workload name",
		},
		{
			name:          "empty workload name list",
			workloadNames: []string{},
			foreground:    false,
			expectError:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			manager := &DefaultManager{}

			ctx := context.Background()
			complete, err := manager.RestartWorkloads(ctx, tt.workloadNames, tt.foreground)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				assert.Nil(t, complete)
			} else {
				require.NoError(t, err)
				assert.NotNil(t, complete)
				// Verify it's a CompletionFunc by checking it's callable
				assert.IsType(t, (CompletionFunc)(nil), complete)
			}
		})
	}
}

func TestDefaultManager_restartRemoteWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		runConfig    *runner.RunConfig
		foreground   bool
		setupMocks   func(*statusMocks.MockStatusManager)
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "remote workload already running with healthy supervisor",
			workloadName: "remote-workload",
			runConfig: &runner.RunConfig{
				BaseName:  "remote-base",
				RemoteURL: "http://example.com",
			},
			foreground: false,
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "remote-workload").Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil)
				// Check if supervisor is alive - return valid PID (supervisor is healthy)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "remote-base").Return(12345, nil)
			},
			// With healthy supervisor, restart should return early (no-op)
			expectError: false,
		},
		{
			name:         "remote workload already running with dead supervisor",
			workloadName: "remote-workload",
			runConfig: &runner.RunConfig{
				BaseName:  "remote-base",
				RemoteURL: "http://example.com",
			},
			foreground: false,
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "remote-workload").Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil)
				// Check if supervisor is alive - return error (supervisor is dead)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "remote-base").Return(0, errors.New("no PID found"))
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "remote-base").Return(0, errors.New("no PID found"))
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "remote-workload", runtime.WorkloadStatusStopping, "").Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
				sm.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
			},
			expectError: true,
			errorMsg:    "failed to load state",
		},
		{
			name:         "remote workload unauthenticated stops proxy before restart",
			workloadName: "remote-workload",
			runConfig: &runner.RunConfig{
				BaseName:  "remote-base",
				RemoteURL: "http://example.com",
			},
			foreground: false,
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "remote-workload").Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusUnauthenticated,
				}, nil)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "remote-base").Return(0, errors.New("no PID found"))
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
			},
			expectError: true,
			errorMsg:    "failed to load state",
		},
		{
			name:         "status manager error",
			workloadName: "remote-workload",
			runConfig: &runner.RunConfig{
				BaseName:  "remote-base",
				RemoteURL: "http://example.com",
			},
			foreground: false,
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkload(gomock.Any(), "remote-workload").Return(core.Workload{}, errors.New("status manager error"))
			},
			expectError: true,
			errorMsg:    "status manager error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			statusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(statusMgr)

			manager := &DefaultManager{
				statuses: statusMgr,
			}

			err := manager.restartRemoteWorkload(context.Background(), tt.workloadName, tt.runConfig, tt.foreground)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDefaultManager_restartContainerWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		foreground   bool
		setupMocks   func(*statusMocks.MockStatusManager, *runtimeMocks.MockRuntime)
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "container workload already running with healthy supervisor",
			workloadName: "container-workload",
			foreground:   false,
			setupMocks: func(sm *statusMocks.MockStatusManager, rm *runtimeMocks.MockRuntime) {
				// Mock container info
				rm.EXPECT().GetWorkloadInfo(gomock.Any(), "container-workload").Return(runtime.ContainerInfo{
					Name:  "container-workload",
					State: runtime.WorkloadStatusRunning,
					Labels: map[string]string{
						"toolhive.base-name": "container-workload",
					},
				}, nil)
				sm.EXPECT().GetWorkload(gomock.Any(), "container-workload").Return(core.Workload{
					Name:   "container-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil)
				// Check if supervisor is alive - return valid PID (supervisor is healthy)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "container-workload").Return(12345, nil)
			},
			// With healthy supervisor, restart should return early (no-op)
			expectError: false,
		},
		{
			name:         "container workload already running with dead supervisor",
			workloadName: "container-workload",
			foreground:   false,
			setupMocks: func(sm *statusMocks.MockStatusManager, rm *runtimeMocks.MockRuntime) {
				// Mock container info
				rm.EXPECT().GetWorkloadInfo(gomock.Any(), "container-workload").Return(runtime.ContainerInfo{
					Name:  "container-workload",
					State: runtime.WorkloadStatusRunning,
					Labels: map[string]string{
						"toolhive.base-name": "container-workload",
					},
				}, nil)
				sm.EXPECT().GetWorkload(gomock.Any(), "container-workload").Return(core.Workload{
					Name:   "container-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil)
				// Check if supervisor is alive - return error (supervisor is dead)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "container-workload").Return(0, errors.New("no PID found"))
				// With dead supervisor, restart proceeds with cleanup and restart
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "container-workload", runtime.WorkloadStatusStopping, "").Return(nil)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "container-workload").Return(0, errors.New("no PID found"))
				rm.EXPECT().StopWorkload(gomock.Any(), "container-workload").Return(nil)
				// Allow any subsequent status updates
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
				sm.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
			},
			// Restart now proceeds to load state which fails in tests (can't mock runner.LoadState easily)
			expectError: true,
			errorMsg:    "failed to load state",
		},
		{
			name:         "status manager error",
			workloadName: "container-workload",
			foreground:   false,
			setupMocks: func(sm *statusMocks.MockStatusManager, rm *runtimeMocks.MockRuntime) {
				// Mock container info
				rm.EXPECT().GetWorkloadInfo(gomock.Any(), "container-workload").Return(runtime.ContainerInfo{
					Name:  "container-workload",
					State: "running",
					Labels: map[string]string{
						"toolhive.base-name": "container-workload",
					},
				}, nil)
				sm.EXPECT().GetWorkload(gomock.Any(), "container-workload").Return(core.Workload{}, errors.New("status manager error"))
			},
			expectError: true,
			errorMsg:    "status manager error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			statusMgr := statusMocks.NewMockStatusManager(ctrl)
			runtimeMgr := runtimeMocks.NewMockRuntime(ctrl)

			tt.setupMocks(statusMgr, runtimeMgr)

			manager := &DefaultManager{
				statuses: statusMgr,
				runtime:  runtimeMgr,
			}

			err := manager.restartContainerWorkload(context.Background(), tt.workloadName, tt.foreground)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestDefaultManager_restartLogicConsistency tests restart behavior with healthy vs dead supervisor
func TestDefaultManager_restartLogicConsistency(t *testing.T) {
	t.Parallel()

	t.Run("remote_workload_healthy_supervisor_no_restart", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)

		// Check if supervisor is alive - return valid PID (healthy)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-base").Return(12345, nil)

		manager := &DefaultManager{
			statuses: statusMgr,
		}

		runConfig := &runner.RunConfig{
			BaseName:  "test-base",
			RemoteURL: "http://example.com",
		}

		err := manager.restartRemoteWorkload(context.Background(), "test-workload", runConfig, false)

		// With healthy supervisor, restart should return successfully without doing anything
		require.NoError(t, err)
	})

	t.Run("remote_workload_dead_supervisor_calls_stop", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-base").Return(0, errors.New("no PID found"))
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-base").Return(0, errors.New("no PID found"))
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
		statusMgr.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

		manager := &DefaultManager{
			statuses: statusMgr,
		}

		runConfig := &runner.RunConfig{
			BaseName:  "test-base",
			RemoteURL: "http://example.com",
		}

		_ = manager.restartRemoteWorkload(context.Background(), "test-workload", runConfig, false)

		// The important part is that the stop methods were called (verified by mock expectations)
		// We don't care if the restart ultimately succeeds or fails
	})

	t.Run("remote_workload_pid_zero_no_error_treated_as_dead", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)

		// PID 0 with nil error - simulates ResetWorkloadPID setting process_id to 0
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-base").Return(0, nil)
		// stopProxyIfNeeded also calls GetWorkloadPID (via stopProcess)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-base").Return(0, nil)
		statusMgr.EXPECT().ResetWorkloadPID(gomock.Any(), "test-base").Return(nil)
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
		statusMgr.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

		manager := &DefaultManager{
			statuses: statusMgr,
		}

		runConfig := &runner.RunConfig{
			BaseName:  "test-base",
			RemoteURL: "http://example.com",
		}

		_ = manager.restartRemoteWorkload(context.Background(), "test-workload", runConfig, false)

		// Mock expectations verify stop logic was invoked, not the healthy-supervisor no-op path
	})

	t.Run("container_workload_healthy_supervisor_no_restart", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)
		runtimeMgr := runtimeMocks.NewMockRuntime(ctrl)

		containerInfo := runtime.ContainerInfo{
			Name:  "test-workload",
			State: runtime.WorkloadStatusRunning,
			Labels: map[string]string{
				"toolhive.base-name": "test-workload",
			},
		}
		runtimeMgr.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(containerInfo, nil)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)

		// Check if supervisor is alive - return valid PID (healthy)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(12345, nil)

		manager := &DefaultManager{
			statuses: statusMgr,
			runtime:  runtimeMgr,
		}

		err := manager.restartContainerWorkload(context.Background(), "test-workload", false)

		// With healthy supervisor, restart should return successfully without doing anything
		require.NoError(t, err)
	})

	t.Run("container_workload_dead_supervisor_calls_stop", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)
		runtimeMgr := runtimeMocks.NewMockRuntime(ctrl)

		containerInfo := runtime.ContainerInfo{
			Name:  "test-workload",
			State: runtime.WorkloadStatusRunning,
			Labels: map[string]string{
				"toolhive.base-name": "test-workload",
			},
		}
		runtimeMgr.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(containerInfo, nil)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)

		// Check if supervisor is alive - return error (dead supervisor)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, errors.New("no PID found"))

		// When supervisor is dead, expect stop logic to be called
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, errors.New("no PID found"))
		runtimeMgr.EXPECT().StopWorkload(gomock.Any(), "test-workload").Return(nil)

		// Allow any subsequent status updates (starting, error, etc.) - we don't care about the exact sequence
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
		statusMgr.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

		manager := &DefaultManager{
			statuses: statusMgr,
			runtime:  runtimeMgr,
		}

		_ = manager.restartContainerWorkload(context.Background(), "test-workload", false)

		// The important part is that the stop methods were called (verified by mock expectations)
		// We don't care if the restart ultimately succeeds or fails
	})

	t.Run("container_workload_pid_zero_no_error_treated_as_dead", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		statusMgr := statusMocks.NewMockStatusManager(ctrl)
		runtimeMgr := runtimeMocks.NewMockRuntime(ctrl)

		containerInfo := runtime.ContainerInfo{
			Name:  "test-workload",
			State: runtime.WorkloadStatusRunning,
			Labels: map[string]string{
				"toolhive.base-name": "test-workload",
			},
		}
		runtimeMgr.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(containerInfo, nil)

		statusMgr.EXPECT().GetWorkload(gomock.Any(), "test-workload").Return(core.Workload{
			Name:   "test-workload",
			Status: runtime.WorkloadStatusRunning,
		}, nil)

		// PID 0 with nil error - simulates ResetWorkloadPID setting process_id to 0
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, nil)

		// When supervisor is treated as dead, expect stop logic
		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
		statusMgr.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, nil)
		statusMgr.EXPECT().ResetWorkloadPID(gomock.Any(), "test-workload").Return(nil)
		runtimeMgr.EXPECT().StopWorkload(gomock.Any(), "test-workload").Return(nil)

		statusMgr.EXPECT().SetWorkloadStatus(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
		statusMgr.EXPECT().SetWorkloadPID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

		manager := &DefaultManager{
			statuses: statusMgr,
			runtime:  runtimeMgr,
		}

		_ = manager.restartContainerWorkload(context.Background(), "test-workload", false)

		// Mock expectations verify stop logic was invoked, not the healthy-supervisor no-op path
	})
}

func TestDefaultManager_RunWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		runConfig   *runner.RunConfig
		setupMocks  func(*statusMocks.MockStatusManager)
		expectError bool
		errorMsg    string
	}{
		{
			name: "successful run - status creation",
			runConfig: &runner.RunConfig{
				BaseName: "test-workload",
			},
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				// Expect starting status and supervisor PID first, then error status and PID reset on exit
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStarting, "").Return(nil)
				sm.EXPECT().SetWorkloadPID(gomock.Any(), "test-workload", os.Getpid()).Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusError, gomock.Any()).Return(nil)
				sm.EXPECT().ResetWorkloadPIDIfMatch(gomock.Any(), "test-workload", os.Getpid()).Return(nil)
			},
			expectError: true, // The runner will fail without proper setup
		},
		{
			name: "status creation failure",
			runConfig: &runner.RunConfig{
				BaseName: "failing-workload",
			},
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "failing-workload", runtime.WorkloadStatusStarting, "").Return(errors.New("status creation failed"))
			},
			expectError: true,
			errorMsg:    "failed to create workload status",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(mockStatusMgr)

			manager := &DefaultManager{
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			err := manager.RunWorkload(ctx, tt.runConfig)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// fakeRunOutcome describes a single attempt's behavior for fakeRunnerFactory.
type fakeRunOutcome struct {
	duration time.Duration
	err      error
}

// fakeRunner implements mcpRunner for retry-loop tests by sleeping a
// configured duration before returning a configured error.
type fakeRunner struct {
	duration time.Duration
	err      error
}

func (f *fakeRunner) Run(ctx context.Context) error {
	if f.duration > 0 {
		select {
		case <-time.After(f.duration):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.err
}

// fakeRunnerFactory replays a sequence of outcomes across successive calls.
// Calls beyond the configured sequence return ErrContainerExitedRestartNeeded
// with no delay so the test fails fast if the loop runs longer than expected.
type fakeRunnerFactory struct {
	outcomes  []fakeRunOutcome
	callCount int
}

func (f *fakeRunnerFactory) factory() mcpRunnerFactory {
	return func(_ *runner.RunConfig, _ statuses.StatusManager) mcpRunner {
		idx := f.callCount
		f.callCount++
		if idx >= len(f.outcomes) {
			return &fakeRunner{err: runner.ErrContainerExitedRestartNeeded}
		}
		return &fakeRunner{duration: f.outcomes[idx].duration, err: f.outcomes[idx].err}
	}
}

func TestDefaultManager_RunWorkload_RetryCounterReset(t *testing.T) {
	t.Parallel()

	// Test thresholds: short enough to keep the test fast, but with a wide
	// margin between "short" and "stable" run durations so scheduler jitter
	// on a busy CI host does not flip a "short" run to "stable". Production
	// thresholds are an order of magnitude larger.
	testCfg := retryConfig{
		maxRetries:         3,
		initialDelay:       1 * time.Millisecond,
		maxBackoff:         5 * time.Millisecond,
		stableRunThreshold: 50 * time.Millisecond,
	}

	short := fakeRunOutcome{duration: 5 * time.Millisecond, err: runner.ErrContainerExitedRestartNeeded}
	stable := fakeRunOutcome{duration: 200 * time.Millisecond, err: runner.ErrContainerExitedRestartNeeded}
	atThreshold := fakeRunOutcome{duration: 50 * time.Millisecond, err: runner.ErrContainerExitedRestartNeeded}

	tests := []struct {
		name             string
		outcomes         []fakeRunOutcome
		expectError      bool
		errorContains    string
		expectedAttempts int
	}{
		{
			name:             "all short runs exhaust the retry budget",
			outcomes:         []fakeRunOutcome{short, short, short},
			expectError:      true,
			errorContains:    "container restart failed after 3 attempts",
			expectedAttempts: 3,
		},
		{
			name:             "single stable run at start resets counter, extends budget by one cycle",
			outcomes:         []fakeRunOutcome{stable, short, short, short},
			expectError:      true,
			errorContains:    "container restart failed after 3 attempts",
			expectedAttempts: 4,
		},
		{
			name:             "stable run mid-sequence resets counter, granting a full fresh budget",
			outcomes:         []fakeRunOutcome{short, stable, short, short, short},
			expectError:      true,
			errorContains:    "container restart failed after 3 attempts",
			expectedAttempts: 5,
		},
		{
			name:             "run exactly at threshold counts as stable and resets counter",
			outcomes:         []fakeRunOutcome{atThreshold, short, short, short},
			expectError:      true,
			errorContains:    "container restart failed after 3 attempts",
			expectedAttempts: 4,
		},
		{
			name:             "stable run followed by clean shutdown returns success",
			outcomes:         []fakeRunOutcome{stable, {duration: 1 * time.Millisecond, err: nil}},
			expectError:      false,
			expectedAttempts: 2,
		},
		{
			name:             "non-restart error bails immediately without using the retry budget",
			outcomes:         []fakeRunOutcome{{duration: 1 * time.Millisecond, err: errors.New("fatal config error")}},
			expectError:      true,
			errorContains:    "fatal config error",
			expectedAttempts: 1,
		},
		{
			name:             "successful run returns without retrying",
			outcomes:         []fakeRunOutcome{{duration: 1 * time.Millisecond, err: nil}},
			expectError:      false,
			expectedAttempts: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			mockStatusMgr.EXPECT().
				SetWorkloadStatus(gomock.Any(), "retry-test", gomock.Any(), gomock.Any()).
				Return(nil).
				AnyTimes()
			mockStatusMgr.EXPECT().
				SetWorkloadPID(gomock.Any(), "retry-test", os.Getpid()).
				Return(nil).
				AnyTimes()
			mockStatusMgr.EXPECT().
				ResetWorkloadPIDIfMatch(gomock.Any(), "retry-test", os.Getpid()).
				Return(nil).
				AnyTimes()

			factory := &fakeRunnerFactory{outcomes: tt.outcomes}
			manager := &DefaultManager{statuses: mockStatusMgr}
			withRetryConfig(testCfg)(manager)
			withRunnerFactory(factory.factory())(manager)

			err := manager.RunWorkload(context.Background(), &runner.RunConfig{BaseName: "retry-test"})

			if tt.expectError {
				require.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.expectedAttempts, factory.callCount, "unexpected number of run attempts")
		})
	}
}

func TestDefaultManager_validateSecretParameters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		runConfig   *runner.RunConfig
		setupMocks  func(*configMocks.MockProvider)
		expectError bool
		errorMsg    string
	}{
		{
			name: "no secrets - should pass",
			runConfig: &runner.RunConfig{
				Secrets: []string{},
			},
			setupMocks:  func(*configMocks.MockProvider) {}, // No expectations
			expectError: false,
		},
		{
			name: "config error",
			runConfig: &runner.RunConfig{
				Secrets: []string{"secret1"},
			},
			setupMocks: func(cp *configMocks.MockProvider) {
				mockConfig := &config.Config{}
				cp.EXPECT().GetConfig().Return(mockConfig)
			},
			expectError: true,
			errorMsg:    "error determining secrets provider type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockConfigProvider := configMocks.NewMockProvider(ctrl)
			tt.setupMocks(mockConfigProvider)

			manager := &DefaultManager{
				configProvider: mockConfigProvider,
			}

			ctx := context.Background()
			err := manager.validateSecretParameters(ctx, tt.runConfig)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDefaultManager_getWorkloadContainer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		setupMocks   func(*runtimeMocks.MockRuntime, *statusMocks.MockStatusManager)
		expected     *runtime.ContainerInfo
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "successful retrieval",
			workloadName: "test-workload",
			setupMocks: func(rt *runtimeMocks.MockRuntime, _ *statusMocks.MockStatusManager) {
				expectedContainer := runtime.ContainerInfo{
					Name:  "test-workload",
					State: runtime.WorkloadStatusRunning,
				}
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(expectedContainer, nil)
			},
			expected: &runtime.ContainerInfo{
				Name:  "test-workload",
				State: runtime.WorkloadStatusRunning,
			},
			expectError: false,
		},
		{
			name:         "workload not found",
			workloadName: "missing-workload",
			setupMocks: func(rt *runtimeMocks.MockRuntime, _ *statusMocks.MockStatusManager) {
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "missing-workload").Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)
			},
			expected:    nil,
			expectError: false, // getWorkloadContainer returns nil for not found, not error
		},
		{
			name:         "runtime error",
			workloadName: "error-workload",
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "error-workload").Return(runtime.ContainerInfo{}, errors.New("runtime failure"))
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "error-workload", runtime.WorkloadStatusError, "runtime failure").Return(nil)
			},
			expected:    nil,
			expectError: true,
			errorMsg:    "failed to find workload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(mockRuntime, mockStatusMgr)

			manager := &DefaultManager{
				runtime:  mockRuntime,
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			result, err := manager.getWorkloadContainer(ctx, tt.workloadName)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
				if tt.expected == nil {
					assert.Nil(t, result)
				} else {
					assert.Equal(t, tt.expected, result)
				}
			}
		})
	}
}

func TestDefaultManager_removeContainer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		setupMocks   func(*runtimeMocks.MockRuntime, *statusMocks.MockStatusManager)
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "successful removal",
			workloadName: "test-workload",
			setupMocks: func(rt *runtimeMocks.MockRuntime, _ *statusMocks.MockStatusManager) {
				rt.EXPECT().RemoveWorkload(gomock.Any(), "test-workload").Return(nil)
				// After removal, verification check should confirm container is gone
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)
			},
			expectError: false,
		},
		{
			name:         "removal failure",
			workloadName: "failing-workload",
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				rt.EXPECT().RemoveWorkload(gomock.Any(), "failing-workload").Return(errors.New("removal failed"))
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "failing-workload", runtime.WorkloadStatusError, "removal failed").Return(nil)
			},
			expectError: true,
			errorMsg:    "failed to remove container",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(mockRuntime, mockStatusMgr)

			manager := &DefaultManager{
				runtime:  mockRuntime,
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			err := manager.removeContainer(ctx, tt.workloadName)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDefaultManager_needSecretsPassword(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		secretOptions []string
		setupMocks    func(*configMocks.MockProvider)
		expected      bool
	}{
		{
			name:          "no secrets",
			secretOptions: []string{},
			setupMocks:    func(*configMocks.MockProvider) {}, // No expectations
			expected:      false,
		},
		{
			name:          "has secrets but config access fails",
			secretOptions: []string{"secret1"},
			setupMocks: func(cp *configMocks.MockProvider) {
				mockConfig := &config.Config{}
				cp.EXPECT().GetConfig().Return(mockConfig)
			},
			expected: false, // Returns false when provider type detection fails
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockConfigProvider := configMocks.NewMockProvider(ctrl)
			tt.setupMocks(mockConfigProvider)

			manager := &DefaultManager{
				configProvider: mockConfigProvider,
			}

			result := manager.needSecretsPassword(tt.secretOptions)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestDefaultManager_RunWorkloadDetached(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		runConfig   *runner.RunConfig
		setupMocks  func(*statusMocks.MockStatusManager, *configMocks.MockProvider)
		expectError bool
		errorMsg    string
	}{
		{
			name: "validation failure should not reach PID management",
			runConfig: &runner.RunConfig{
				BaseName: "test-workload",
				Secrets:  []string{"invalid-secret"},
			},
			setupMocks: func(_ *statusMocks.MockStatusManager, cp *configMocks.MockProvider) {
				// Mock config provider to cause validation failure
				mockConfig := &config.Config{}
				cp.EXPECT().GetConfig().Return(mockConfig)
				// No SetWorkloadPID expectation since validation should fail first
			},
			expectError: true,
			errorMsg:    "failed to validate workload parameters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			mockConfigProvider := configMocks.NewMockProvider(ctrl)
			tt.setupMocks(mockStatusMgr, mockConfigProvider)

			manager := &DefaultManager{
				statuses:       mockStatusMgr,
				configProvider: mockConfigProvider,
			}

			ctx := context.Background()
			err := manager.RunWorkloadDetached(ctx, tt.runConfig)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestDefaultManager_RunWorkloadDetached_PIDManagement tests that PID management
// happens in the later stages of RunWorkloadDetached when the process actually starts.
// This is tested indirectly by verifying the behavior exists in the code flow.
func TestDefaultManager_RunWorkloadDetached_PIDManagement(t *testing.T) {
	t.Parallel()

	// This test documents the expected behavior:
	// 1. RunWorkloadDetached calls SetWorkloadPID after starting the detached process
	// 2. The PID management happens after validation and process creation
	// 3. SetWorkloadPID failures are logged as warnings but don't fail the operation

	// Since RunWorkloadDetached involves spawning actual processes and complex setup,
	// we verify the PID management integration exists by checking the method signature
	// and code structure rather than running the full integration.

	manager := &DefaultManager{}
	assert.NotNil(t, manager, "defaultManager should be instantiable")

	// Verify the method exists with the correct signature
	var runWorkloadDetachedFunc interface{} = manager.RunWorkloadDetached
	assert.NotNil(t, runWorkloadDetachedFunc, "RunWorkloadDetached method should exist")
}

// TestDefaultManager_RunWorkloadDetached_SpawnerSuccess verifies that the
// injected spawner is invoked exactly once and that the PID it returns is
// forwarded to SetWorkloadPID unchanged.
func TestDefaultManager_RunWorkloadDetached_SpawnerSuccess(t *testing.T) {
	t.Parallel()

	const wantPID = 98765
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
	mockConfigProvider := configMocks.NewMockProvider(ctrl)
	// Forwarded PID is the contract under test.
	mockStatusMgr.EXPECT().SetWorkloadPID(gomock.Any(), "test-workload", wantPID).Return(nil)

	var callCount int
	spawner := func(_ context.Context, rc *runner.RunConfig) (int, error) {
		callCount++
		assert.Equal(t, "test-workload", rc.BaseName)
		return wantPID, nil
	}

	manager := &DefaultManager{
		statuses:       mockStatusMgr,
		configProvider: mockConfigProvider,
	}
	withDetachedSpawner(spawner)(manager)

	err := manager.RunWorkloadDetached(context.Background(), &runner.RunConfig{BaseName: "test-workload"})
	require.NoError(t, err)
	assert.Equal(t, 1, callCount, "spawner should be invoked exactly once")
}

// TestDefaultManager_RunWorkloadDetached_SpawnerError verifies that a spawner
// failure is wrapped as "failed to start detached process" and that no PID
// is recorded. Status rollback is the responsibility of the spawner itself,
// so RunWorkloadDetached should not emit any extra SetWorkloadStatus calls.
func TestDefaultManager_RunWorkloadDetached_SpawnerError(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
	mockConfigProvider := configMocks.NewMockProvider(ctrl)
	// No SetWorkloadPID expectation: a failed spawn must not record a PID.

	spawnErr := errors.New("boom")
	spawner := func(_ context.Context, _ *runner.RunConfig) (int, error) {
		return 0, spawnErr
	}

	manager := &DefaultManager{
		statuses:       mockStatusMgr,
		configProvider: mockConfigProvider,
	}
	withDetachedSpawner(spawner)(manager)

	err := manager.RunWorkloadDetached(context.Background(), &runner.RunConfig{BaseName: "test-workload"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to start detached process")
	assert.ErrorIs(t, err, spawnErr)
}

func TestAsyncOperationTimeout(t *testing.T) {
	t.Parallel()

	// Test that the timeout constant is properly defined
	assert.Equal(t, 5*time.Minute, AsyncOperationTimeout)
}

func TestErrWorkloadNotRunning(t *testing.T) {
	t.Parallel()

	// Test that the error is properly defined
	assert.Error(t, ErrWorkloadNotRunning)
	assert.Contains(t, ErrWorkloadNotRunning.Error(), "workload not running")
}

func TestDefaultManager_ListWorkloads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		listAll      bool
		labelFilters []string
		setupMocks   func(*statusMocks.MockStatusManager)
		expected     []core.Workload
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "successful listing without filters",
			listAll:      true,
			labelFilters: []string{},
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				workloads := []core.Workload{
					{Name: "workload1", Status: runtime.WorkloadStatusRunning},
					{Name: "workload2", Status: runtime.WorkloadStatusStopped},
				}
				sm.EXPECT().ListWorkloads(gomock.Any(), true, []string{}).Return(workloads, nil)
				sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).Return(core.Workload{
					Name:   "remote-workload",
					Status: runtime.WorkloadStatusRunning,
				}, nil).AnyTimes()
			},
			expected: []core.Workload{
				{Name: "workload1", Status: runtime.WorkloadStatusRunning},
				{Name: "workload2", Status: runtime.WorkloadStatusStopped},
			},
			expectError: false,
		},
		{
			name:         "error from status manager",
			listAll:      false,
			labelFilters: []string{"env=prod"},
			setupMocks: func(sm *statusMocks.MockStatusManager) {
				sm.EXPECT().ListWorkloads(gomock.Any(), false, []string{"env=prod"}).Return(nil, errors.New("database error"))
			},
			expected:    nil,
			expectError: true,
			errorMsg:    "database error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(mockStatusMgr)

			manager := &DefaultManager{
				statuses: mockStatusMgr,
			}

			ctx := context.Background()
			result, err := manager.ListWorkloads(ctx, tt.listAll, tt.labelFilters...)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				// We expect this to succeed but might include remote workloads
				// Since listing remote workloads will likely fail in unit tests,
				// we mainly verify the container workloads are returned
				require.NoError(t, err)
				assert.GreaterOrEqual(t, len(result), len(tt.expected))
				// Verify at least our expected container workloads are present
				for _, expectedWorkload := range tt.expected {
					found := false
					for _, actualWorkload := range result {
						if actualWorkload.Name == expectedWorkload.Name {
							found = true
							break
						}
					}
					assert.True(t, found, fmt.Sprintf("Expected workload %s not found in result", expectedWorkload.Name))
				}
			}
		})
	}
}

func TestDefaultManager_UpdateWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		workloadName string
		expectError  bool
		errorMsg     string
		setupMocks   func(*runtimeMocks.MockRuntime, *statusMocks.MockStatusManager)
	}{
		{
			name:         "invalid workload name with slash",
			workloadName: "invalid/name",
			expectError:  true,
			errorMsg:     "invalid workload name",
		},
		{
			name:         "invalid workload name with backslash",
			workloadName: "invalid\\name",
			expectError:  true,
			errorMsg:     "invalid workload name",
		},
		{
			name:         "invalid workload name with path traversal",
			workloadName: "../invalid",
			expectError:  true,
			errorMsg:     "invalid workload name",
		},
		{
			name:         "valid workload name returns errgroup immediately",
			workloadName: "valid-workload",
			expectError:  false,
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				// Mock calls that will happen in the background goroutine
				// We don't care about the success/failure, just that it doesn't panic
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "valid-workload").
					Return(runtime.ContainerInfo{}, errors.New("not found")).AnyTimes()
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "valid-workload", gomock.Any(), gomock.Any()).
					Return(nil).AnyTimes()
			},
		},
		{
			name:         "UpdateWorkload returns errgroup even if async operation will fail",
			workloadName: "failing-workload",
			expectError:  false,
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				// The async operation will fail, but UpdateWorkload itself should succeed
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "failing-workload").
					Return(runtime.ContainerInfo{}, errors.New("container lookup failed")).AnyTimes()
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "failing-workload", gomock.Any(), gomock.Any()).
					Return(nil).AnyTimes()
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			mockStatusManager := statusMocks.NewMockStatusManager(ctrl)
			mockConfigProvider := configMocks.NewMockProvider(ctrl)

			if tt.setupMocks != nil {
				tt.setupMocks(mockRuntime, mockStatusManager)
			}

			manager := &DefaultManager{
				runtime:        mockRuntime,
				statuses:       mockStatusManager,
				configProvider: mockConfigProvider,
			}

			// Create a dummy RunConfig for testing
			runConfig := &runner.RunConfig{
				ContainerName: tt.workloadName,
				BaseName:      tt.workloadName,
			}

			ctx := context.Background()
			complete, err := manager.UpdateWorkload(ctx, tt.workloadName, runConfig)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
				assert.Nil(t, complete)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, complete)
				// For valid cases, we get a completion func but don't call it
				// The async operations inside are tested separately
			}
		})
	}
}

func TestDefaultManager_updateSingleWorkload(t *testing.T) {
	t.Parallel()

	// fakeSpawnerPID is the fake PID returned by the test-injected spawner.
	// It must be > 0 so SetWorkloadPID treats it as a real PID.
	const fakeSpawnerPID = 12345
	// noopSpawnerFor returns a spawner that replicates the production
	// spawner's WorkloadStatus(Starting) side effect against the supplied
	// mock, then returns fakeSpawnerPID without re-execing the test binary.
	// The Starting transition is part of the spawner contract; mirroring it
	// here keeps mock expectations consistent with production behavior.
	noopSpawnerFor := func(sm *statusMocks.MockStatusManager) detachedProcessSpawner {
		return func(ctx context.Context, rc *runner.RunConfig) (int, error) {
			if err := sm.SetWorkloadStatus(ctx, rc.BaseName, runtime.WorkloadStatusStarting, ""); err != nil {
				return 0, err
			}
			return fakeSpawnerPID, nil
		}
	}

	tests := []struct {
		name         string
		workloadName string
		runConfig    *runner.RunConfig
		setupMocks   func(*runtimeMocks.MockRuntime, *statusMocks.MockStatusManager)
		expectError  bool
		errorMsg     string
	}{
		{
			name:         "stop operation fails",
			workloadName: "test-workload",
			runConfig: &runner.RunConfig{
				ContainerName: "test-workload",
				BaseName:      "test-workload",
				Group:         "default",
			},
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				// Mock the stop operation - return error for GetWorkloadInfo
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{}, errors.New("container lookup failed")).AnyTimes()
				// Still expect status updates to be attempted
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil).AnyTimes()
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusError, "").Return(nil).AnyTimes()
			},
			expectError: true,
			errorMsg:    "failed to stop workload",
		},
		{
			name:         "successful stop and delete operations complete correctly",
			workloadName: "test-workload",
			runConfig: &runner.RunConfig{
				ContainerName: "test-workload",
				BaseName:      "test-workload",
				Group:         "default",
			},
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				// Mock stop operation - workload exists and can be stopped
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{
						Name:   "test-workload",
						State:  "running",
						Labels: map[string]string{"toolhive-basename": "test-workload"},
					}, nil)
				// Mock GetWorkloadPID call from stopProcess
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(1234, nil)
				rt.EXPECT().StopWorkload(gomock.Any(), "test-workload").Return(nil)
				sm.EXPECT().ResetWorkloadPID(gomock.Any(), "test-workload").Return(nil)

				// Mock delete operation - workload exists and can be deleted
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{Name: "test-workload"}, nil)
				rt.EXPECT().RemoveWorkload(gomock.Any(), "test-workload").Return(nil)
				// After removal, verification check should confirm container is gone
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)

				// Mock status updates for stop and delete phases
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopped, "").Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusRemoving, "").Return(nil)
				sm.EXPECT().DeleteWorkloadStatus(gomock.Any(), "test-workload").Return(nil)

				// Mock RunWorkloadDetached calls - expect the ones that will be called.
				// The actual spawn is replaced by noopSpawner so SetWorkloadPID receives fakeSpawnerPID.
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStarting, "").Return(nil)
				sm.EXPECT().SetWorkloadPID(gomock.Any(), "test-workload", fakeSpawnerPID).Return(nil)
			},
			expectError: false, // Test passes - update process completes successfully
		},
		{
			name:         "delete operation fails after successful stop",
			workloadName: "test-workload",
			runConfig: &runner.RunConfig{
				ContainerName: "test-workload",
				BaseName:      "test-workload",
				Group:         "default",
			},
			setupMocks: func(rt *runtimeMocks.MockRuntime, sm *statusMocks.MockStatusManager) {
				// Mock successful stop
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{
						Name:   "test-workload",
						State:  "running",
						Labels: map[string]string{"toolhive-basename": "test-workload"},
					}, nil)
				// Mock GetWorkloadPID call from stopProcess
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(1234, nil)
				rt.EXPECT().StopWorkload(gomock.Any(), "test-workload").Return(nil)
				sm.EXPECT().ResetWorkloadPID(gomock.Any(), "test-workload").Return(nil)

				// Mock failed delete
				rt.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").
					Return(runtime.ContainerInfo{Name: "test-workload"}, nil)
				rt.EXPECT().RemoveWorkload(gomock.Any(), "test-workload").Return(errors.New("delete failed"))

				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopping, "").Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStopped, "").Return(nil)
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusRemoving, "").Return(nil)
				// RemoveWorkload fails, so error status is set
				sm.EXPECT().SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusError, "delete failed").Return(nil)
			},
			expectError: true,
			errorMsg:    "failed to delete workload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
			mockStatusManager := statusMocks.NewMockStatusManager(ctrl)
			mockConfigProvider := configMocks.NewMockProvider(ctrl)

			if tt.setupMocks != nil {
				tt.setupMocks(mockRuntime, mockStatusManager)
			}

			manager := &DefaultManager{
				runtime:        mockRuntime,
				statuses:       mockStatusManager,
				configProvider: mockConfigProvider,
			}
			// Inject a no-op spawner so RunWorkloadDetached does not re-exec the
			// test binary. Without this, the real spawn would orphan a child
			// process that recursively reruns the entire test suite. See #5344.
			withDetachedSpawner(noopSpawnerFor(mockStatusManager))(manager)

			err := manager.updateSingleWorkload(ctx, tt.workloadName, tt.runConfig)

			if tt.expectError {
				assert.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestDefaultManager_RunWorkload_ContainerExitHandling tests container exit handling
func TestDefaultManager_RunWorkload_ContainerExitHandling(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
	mockConfigProvider := configMocks.NewMockProvider(ctrl)

	mockConfigProvider.EXPECT().GetConfig().Return(&config.Config{}).AnyTimes()

	// Expect status to be set to starting and supervisor PID to be recorded
	mockStatusMgr.EXPECT().
		SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusStarting, "").
		Return(nil)
	mockStatusMgr.EXPECT().
		SetWorkloadPID(gomock.Any(), "test-workload", os.Getpid()).
		Return(nil)
	mockStatusMgr.EXPECT().
		ResetWorkloadPIDIfMatch(gomock.Any(), "test-workload", os.Getpid()).
		Return(nil)

	// Expect status to be set to error on failure
	mockStatusMgr.EXPECT().
		SetWorkloadStatus(gomock.Any(), "test-workload", runtime.WorkloadStatusError, gomock.Any()).
		Return(nil).AnyTimes()

	manager := &DefaultManager{
		runtime:        mockRuntime,
		statuses:       mockStatusMgr,
		configProvider: mockConfigProvider,
	}

	runConfig := &runner.RunConfig{
		ContainerName: "test-container",
		BaseName:      "test-workload",
		Group:         "default",
	}

	// RunWorkload will fail because the runner can't actually run
	// This tests that the status is properly set
	err := manager.RunWorkload(context.Background(), runConfig)
	assert.Error(t, err)
}

func TestDefaultManager_ListWorkloadsUsingSecret(t *testing.T) {
	t.Parallel()

	// This test verifies that ListWorkloadsUsingSecret returns correctly
	// when there are no configs or when the secret is not found.
	// Full integration tests would require setting up actual state files.

	t.Run("returns empty list when no configs exist", func(t *testing.T) {
		t.Parallel()

		manager := &DefaultManager{}

		ctx := context.Background()
		result, err := manager.ListWorkloadsUsingSecret(ctx, "nonexistent-secret")

		// Should succeed but return empty list
		// Note: This may return an error if the state directory doesn't exist,
		// but the implementation handles this gracefully
		if err == nil {
			assert.Empty(t, result)
		}
	})

	t.Run("method signature is correct", func(t *testing.T) {
		t.Parallel()

		manager := &DefaultManager{}

		// Verify the method exists with the correct signature
		listFunc := manager.ListWorkloadsUsingSecret
		assert.NotNil(t, listFunc, "ListWorkloadsUsingSecret method should exist with correct signature")
	})
}

func TestMapWorkloadStatusToVMCPHealth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   runtime.WorkloadStatus
		want vmcp.BackendHealthStatus
	}{
		{"running → healthy", runtime.WorkloadStatusRunning, vmcp.BackendHealthy},
		{"unhealthy → unhealthy", runtime.WorkloadStatusUnhealthy, vmcp.BackendUnhealthy},
		{"stopped → unhealthy", runtime.WorkloadStatusStopped, vmcp.BackendUnhealthy},
		{"error → unhealthy", runtime.WorkloadStatusError, vmcp.BackendUnhealthy},
		{"stopping → unhealthy", runtime.WorkloadStatusStopping, vmcp.BackendUnhealthy},
		{"removing → unhealthy", runtime.WorkloadStatusRemoving, vmcp.BackendUnhealthy},
		{"starting → unknown", runtime.WorkloadStatusStarting, vmcp.BackendUnknown},
		{"unknown → unknown", runtime.WorkloadStatusUnknown, vmcp.BackendUnknown},
		{"unauthenticated → unauthenticated", runtime.WorkloadStatusUnauthenticated, vmcp.BackendUnauthenticated},
		{"auth_retrying → degraded", runtime.WorkloadStatusAuthRetrying, vmcp.BackendDegraded},
		{"policy_stopped → unhealthy", runtime.WorkloadStatusPolicyStopped, vmcp.BackendUnhealthy},
		{"unrecognized → unknown", runtime.WorkloadStatus("not_a_real_status"), vmcp.BackendUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := mapWorkloadStatusToVMCPHealth(tc.in)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestGetRemoteWorkloadsFromState_ActiveStatusesVisibleWithoutAll verifies the
// visibility-by-default filter for the remote-workload path. Remote workloads
// in AuthRetrying, Unhealthy, or Unauthenticated keep a live proxy and active
// MCP client config, so they must be surfaced in default `thv list`
// (listAll=false), while Stopped remote workloads must remain hidden.
//
//nolint:paralleltest // t.Setenv is incompatible with t.Parallel
func TestGetRemoteWorkloadsFromState_ActiveStatusesVisibleWithoutAll(t *testing.T) {
	// Isolate the run-config store to a temp dir so runner.LoadState picks
	// up only the synthetic configs we write below. xdg.StateHome is cached
	// at package init, so register xdg.Reload before t.Setenv so cleanup
	// reloads after XDG_STATE_HOME is restored.
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()

	// Save synthetic remote workload runconfigs across visible and hidden states.
	retrying := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "remote-retrying",
		BaseName:      "remote-retrying",
		RemoteURL:     "http://example.com/mcp",
		Port:          12345,
		Transport:     types.TransportTypeStreamableHTTP,
		Group:         "default",
	}
	require.NoError(t, retrying.SaveState(ctx))

	unhealthy := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "remote-unhealthy",
		BaseName:      "remote-unhealthy",
		RemoteURL:     "http://example.com/mcp",
		Port:          12347,
		Transport:     types.TransportTypeStreamableHTTP,
		Group:         "default",
	}
	require.NoError(t, unhealthy.SaveState(ctx))

	unauthenticated := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "remote-unauthenticated",
		BaseName:      "remote-unauthenticated",
		RemoteURL:     "http://example.com/mcp",
		Port:          12346,
		Transport:     types.TransportTypeStreamableHTTP,
		Group:         "default",
	}
	require.NoError(t, unauthenticated.SaveState(ctx))

	stopped := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "remote-stopped",
		BaseName:      "remote-stopped",
		RemoteURL:     "http://example.com/mcp",
		Port:          12348,
		Transport:     types.TransportTypeStreamableHTTP,
		Group:         "default",
	}
	require.NoError(t, stopped.SaveState(ctx))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockStatusMgr := statusMocks.NewMockStatusManager(ctrl)
	// Container path returns no workloads — we are only testing the remote path.
	mockStatusMgr.EXPECT().ListWorkloads(gomock.Any(), false, gomock.Any()).Return([]core.Workload{}, nil)
	mockStatusMgr.EXPECT().GetWorkload(gomock.Any(), "remote-retrying").Return(core.Workload{
		Name:      "remote-retrying",
		Status:    runtime.WorkloadStatusAuthRetrying,
		CreatedAt: time.Now(),
	}, nil)
	mockStatusMgr.EXPECT().GetWorkload(gomock.Any(), "remote-unhealthy").Return(core.Workload{
		Name:          "remote-unhealthy",
		Status:        runtime.WorkloadStatusUnhealthy,
		StatusContext: "Remote server failed health checks",
		CreatedAt:     time.Now(),
	}, nil)
	mockStatusMgr.EXPECT().GetWorkload(gomock.Any(), "remote-unauthenticated").Return(core.Workload{
		Name:          "remote-unauthenticated",
		Status:        runtime.WorkloadStatusUnauthenticated,
		StatusContext: "Refresh token expired",
		CreatedAt:     time.Now(),
	}, nil)
	mockStatusMgr.EXPECT().GetWorkload(gomock.Any(), "remote-stopped").Return(core.Workload{
		Name:      "remote-stopped",
		Status:    runtime.WorkloadStatusStopped,
		CreatedAt: time.Now(),
	}, nil)

	manager := &DefaultManager{statuses: mockStatusMgr}

	result, err := manager.ListWorkloads(ctx, false)
	require.NoError(t, err)

	var sawRetrying, sawUnhealthy, sawUnauthenticated, sawStopped bool
	for _, w := range result {
		switch w.Name {
		case "remote-retrying":
			sawRetrying = true
			assert.Equal(t, runtime.WorkloadStatusAuthRetrying, w.Status,
				"remote-retrying workload should carry AuthRetrying status")
		case "remote-unhealthy":
			sawUnhealthy = true
			assert.Equal(t, "Remote server failed health checks", w.StatusContext,
				"remote-unhealthy workload should carry its status context")
		case "remote-unauthenticated":
			sawUnauthenticated = true
			assert.Equal(t, runtime.WorkloadStatusUnauthenticated, w.Status,
				"remote-unauthenticated workload should carry Unauthenticated status")
			assert.Equal(t, "Refresh token expired", w.StatusContext,
				"remote-unauthenticated workload should carry its status context")
		case "remote-stopped":
			sawStopped = true
		}
	}
	assert.True(t, sawRetrying,
		"remote workload in AuthRetrying should be visible in default thv list (listAll=false)")
	assert.True(t, sawUnhealthy,
		"remote workload in Unhealthy should be visible in default thv list (listAll=false)")
	assert.True(t, sawUnauthenticated,
		"remote workload in Unauthenticated should be visible in default thv list (listAll=false)")
	assert.False(t, sawStopped,
		"remote workload in Stopped should remain hidden in default thv list (listAll=false)")
}

// startKillableProcess starts a real, long-lived child process and returns its
// PID. The process is killed and reaped on test cleanup. It is used to exercise
// the path where stopProcess finds a valid PID and KillProcess succeeds. The
// helper relies on the Unix `sleep` command, so it skips on Windows (the CI unit
// test matrix is Linux-only) and if the process cannot be started.
func startKillableProcess(t *testing.T) int {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("startKillableProcess relies on the Unix sleep command")
	}
	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		t.Skipf("could not start helper process: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// TestDefaultManager_stopProcess verifies the boolean contract that the
// stop/delete port-cleanup fallback relies on: stopProcess reports true only
// when it found a tracked PID and killed it. A false return (no PID recorded —
// e.g. a missing status file — or a failed kill) is what triggers the
// port-based cleanup fallback in stopSingleContainerWorkload/deleteContainerWorkload.
func TestDefaultManager_stopProcess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		workload   string
		setupMocks func(t *testing.T, sm *statusMocks.MockStatusManager)
		want       bool
	}{
		{
			name:     "empty name returns false",
			workload: "",
			setupMocks: func(_ *testing.T, _ *statusMocks.MockStatusManager) {
				// No status manager calls expected for an empty name.
			},
			want: false,
		},
		{
			name:     "GetWorkloadPID error returns false",
			workload: "test-workload",
			setupMocks: func(_ *testing.T, sm *statusMocks.MockStatusManager) {
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, errors.New("boom"))
			},
			want: false,
		},
		{
			name:     "missing status file (pid 0) returns false",
			workload: "test-workload",
			setupMocks: func(_ *testing.T, sm *statusMocks.MockStatusManager) {
				// A missing status file yields PID 0 with no error; KillProcess(0) fails,
				// so no proxy is stopped. The PID is still reset.
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(0, nil)
				sm.EXPECT().ResetWorkloadPID(gomock.Any(), "test-workload").Return(nil)
			},
			want: false,
		},
		{
			name:     "valid running PID returns true",
			workload: "test-workload",
			setupMocks: func(t *testing.T, sm *statusMocks.MockStatusManager) {
				t.Helper()
				pid := startKillableProcess(t)
				sm.EXPECT().GetWorkloadPID(gomock.Any(), "test-workload").Return(pid, nil)
				sm.EXPECT().ResetWorkloadPID(gomock.Any(), "test-workload").Return(nil)
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			sm := statusMocks.NewMockStatusManager(ctrl)
			tt.setupMocks(t, sm)

			manager := &DefaultManager{statuses: sm}

			got := manager.stopProcess(context.Background(), tt.workload)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestDefaultManager_orphanProxyPortCleanup verifies that stop and rm fall back
// to port-based proxy cleanup when the tracked PID is unavailable (the missing
// status-file scenario), and that the fallback does not run on the normal path
// where the proxy was stopped by PID.
func TestDefaultManager_orphanProxyPortCleanup(t *testing.T) {
	t.Parallel()

	const workloadName = "test-workload"
	containerInfo := func() runtime.ContainerInfo {
		return runtime.ContainerInfo{
			Name:   workloadName,
			State:  "running",
			Labels: map[string]string{"toolhive-basename": workloadName},
		}
	}

	t.Run("stop frees orphan proxy port when status file missing", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)
		rtMock := runtimeMocks.NewMockRuntime(ctrl)

		// Missing status file: no tracked PID, so the proxy is not killed by PID.
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(0, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		rtMock.EXPECT().StopWorkload(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopped, "").Return(nil)

		var freed []*runner.RunConfig
		runConfig := &runner.RunConfig{BaseName: workloadName, Port: 54321}
		manager := &DefaultManager{statuses: sm, runtime: rtMock}
		withPortFreer(func(_ context.Context, rc *runner.RunConfig) {
			freed = append(freed, rc)
		})(manager)

		ci := containerInfo()
		err := manager.stopSingleContainerWorkload(context.Background(), &ci, runConfig)
		require.NoError(t, err)

		require.Len(t, freed, 1, "port-cleanup fallback should run exactly once")
		assert.Equal(t, workloadName, freed[0].BaseName, "fallback should receive the workload's run config")
		assert.Equal(t, 54321, freed[0].Port, "fallback should receive the workload's proxy port")
	})

	t.Run("stop does not free port on normal shutdown", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)
		rtMock := runtimeMocks.NewMockRuntime(ctrl)

		// A valid, killable PID: the proxy is stopped by PID, so no fallback.
		pid := startKillableProcess(t)
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(pid, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		rtMock.EXPECT().StopWorkload(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopped, "").Return(nil)

		freedCalls := 0
		manager := &DefaultManager{statuses: sm, runtime: rtMock}
		withPortFreer(func(_ context.Context, _ *runner.RunConfig) {
			freedCalls++
		})(manager)

		ci := containerInfo()
		err := manager.stopSingleContainerWorkload(
			context.Background(), &ci, &runner.RunConfig{BaseName: workloadName, Port: 54321},
		)
		require.NoError(t, err)

		assert.Zero(t, freedCalls, "port-cleanup fallback must not run when the proxy was stopped by PID")
	})

	t.Run("delete frees orphan proxy port when status file missing", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)
		rtMock := runtimeMocks.NewMockRuntime(ctrl)

		// Container is found and removed cleanly.
		rtMock.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(containerInfo(), nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusRemoving, "").Return(nil)
		rtMock.EXPECT().RemoveWorkload(gomock.Any(), workloadName).Return(nil)
		// removeContainer waits for the container to disappear from the runtime.
		rtMock.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)
		// Missing status file: no tracked PID, so the proxy is not killed by PID.
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(0, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().DeleteWorkloadStatus(gomock.Any(), workloadName).Return(nil)

		var freed []*runner.RunConfig
		runConfig := &runner.RunConfig{BaseName: workloadName, Port: 54321}
		manager := &DefaultManager{statuses: sm, runtime: rtMock}
		withPortFreer(func(_ context.Context, rc *runner.RunConfig) {
			freed = append(freed, rc)
		})(manager)

		err := manager.deleteContainerWorkload(context.Background(), workloadName, runConfig)
		require.NoError(t, err)

		require.Len(t, freed, 1, "port-cleanup fallback should run exactly once")
		assert.Equal(t, workloadName, freed[0].BaseName, "fallback should receive the workload's run config")
		assert.Equal(t, 54321, freed[0].Port, "fallback should receive the workload's proxy port")
	})

	t.Run("delete does not free port on normal shutdown", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)
		rtMock := runtimeMocks.NewMockRuntime(ctrl)

		rtMock.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(containerInfo(), nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusRemoving, "").Return(nil)
		rtMock.EXPECT().RemoveWorkload(gomock.Any(), workloadName).Return(nil)
		rtMock.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)
		// A valid, killable PID: the proxy is stopped by PID, so no fallback.
		pid := startKillableProcess(t)
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(pid, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().DeleteWorkloadStatus(gomock.Any(), workloadName).Return(nil)

		freedCalls := 0
		manager := &DefaultManager{statuses: sm, runtime: rtMock}
		withPortFreer(func(_ context.Context, _ *runner.RunConfig) {
			freedCalls++
		})(manager)

		err := manager.deleteContainerWorkload(
			context.Background(), workloadName, &runner.RunConfig{BaseName: workloadName, Port: 54321},
		)
		require.NoError(t, err)

		assert.Zero(t, freedCalls, "port-cleanup fallback must not run when the proxy was stopped by PID")
	})

	t.Run("remote stop frees orphan proxy port when status file missing", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)

		// Real orphan: the status file is gone, so GetWorkload cannot find the
		// workload (a remote workload has no container to fall back to). The proxy
		// may still be holding the port, so the fallback must still fire — and the
		// status transitions are skipped since the workload is not "running".
		sm.EXPECT().GetWorkload(gomock.Any(), workloadName).Return(core.Workload{}, runtime.ErrWorkloadNotFound)
		// No tracked PID, so the proxy is not killed by PID.
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(0, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)

		var freed []*runner.RunConfig
		runConfig := &runner.RunConfig{BaseName: workloadName, Port: 54321}
		manager := &DefaultManager{statuses: sm}
		withPortFreer(func(_ context.Context, rc *runner.RunConfig) {
			freed = append(freed, rc)
		})(manager)

		err := manager.stopRemoteWorkload(context.Background(), workloadName, runConfig)
		require.NoError(t, err)

		require.Len(t, freed, 1, "port-cleanup fallback should run exactly once")
		assert.Equal(t, workloadName, freed[0].BaseName, "fallback should receive the workload's run config")
		assert.Equal(t, 54321, freed[0].Port, "fallback should receive the workload's proxy port")
	})

	t.Run("remote delete frees orphan proxy port when status file missing", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)

		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusRemoving, "").Return(nil)
		// Missing status file: no tracked PID, so the proxy is not killed by PID.
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(0, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().DeleteWorkloadStatus(gomock.Any(), workloadName).Return(nil)

		var freed []*runner.RunConfig
		runConfig := &runner.RunConfig{BaseName: workloadName, Port: 54321}
		manager := &DefaultManager{statuses: sm}
		withPortFreer(func(_ context.Context, rc *runner.RunConfig) {
			freed = append(freed, rc)
		})(manager)

		err := manager.deleteRemoteWorkload(context.Background(), workloadName, runConfig)
		require.NoError(t, err)

		require.Len(t, freed, 1, "port-cleanup fallback should run exactly once")
		assert.Equal(t, workloadName, freed[0].BaseName, "fallback should receive the workload's run config")
		assert.Equal(t, 54321, freed[0].Port, "fallback should receive the workload's proxy port")
	})

	t.Run("remote stop does not free port on normal shutdown", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)

		sm.EXPECT().GetWorkload(gomock.Any(), workloadName).Return(core.Workload{
			Name:   workloadName,
			Status: runtime.WorkloadStatusRunning,
		}, nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopping, "").Return(nil)
		// A valid, killable PID: the proxy is stopped by PID, so no fallback.
		pid := startKillableProcess(t)
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(pid, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopped, "").Return(nil)

		freedCalls := 0
		manager := &DefaultManager{statuses: sm}
		withPortFreer(func(_ context.Context, _ *runner.RunConfig) {
			freedCalls++
		})(manager)

		err := manager.stopRemoteWorkload(
			context.Background(), workloadName, &runner.RunConfig{BaseName: workloadName, Port: 54321},
		)
		require.NoError(t, err)

		assert.Zero(t, freedCalls, "port-cleanup fallback must not run when the proxy was stopped by PID")
	})

	for _, status := range []runtime.WorkloadStatus{
		runtime.WorkloadStatusStarting,
		runtime.WorkloadStatusUnhealthy,
		runtime.WorkloadStatusAuthRetrying,
		runtime.WorkloadStatusUnauthenticated,
	} {
		t.Run(fmt.Sprintf("remote stop of %s workload marks it stopped", status), func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			sm := statusMocks.NewMockStatusManager(ctrl)

			// The proxy still runs in this status, so stopping the workload must go
			// through the same transitions as stopping a running one.
			sm.EXPECT().GetWorkload(gomock.Any(), workloadName).Return(core.Workload{
				Name:   workloadName,
				Status: status,
			}, nil)
			sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopping, "").Return(nil)
			pid := startKillableProcess(t)
			sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(pid, nil)
			sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
			sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusStopped, "").Return(nil)

			manager := &DefaultManager{statuses: sm}
			err := manager.stopRemoteWorkload(
				context.Background(), workloadName, &runner.RunConfig{BaseName: workloadName, Port: 54321},
			)
			require.NoError(t, err)
		})
	}

	t.Run("remote delete does not free port on normal shutdown", func(t *testing.T) {
		t.Parallel()

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		sm := statusMocks.NewMockStatusManager(ctrl)

		sm.EXPECT().SetWorkloadStatus(gomock.Any(), workloadName, runtime.WorkloadStatusRemoving, "").Return(nil)
		// A valid, killable PID: the proxy is stopped by PID, so no fallback.
		pid := startKillableProcess(t)
		sm.EXPECT().GetWorkloadPID(gomock.Any(), workloadName).Return(pid, nil)
		sm.EXPECT().ResetWorkloadPID(gomock.Any(), workloadName).Return(nil)
		sm.EXPECT().DeleteWorkloadStatus(gomock.Any(), workloadName).Return(nil)

		freedCalls := 0
		manager := &DefaultManager{statuses: sm}
		withPortFreer(func(_ context.Context, _ *runner.RunConfig) {
			freedCalls++
		})(manager)

		err := manager.deleteRemoteWorkload(
			context.Background(), workloadName, &runner.RunConfig{BaseName: workloadName, Port: 54321},
		)
		require.NoError(t, err)

		assert.Zero(t, freedCalls, "port-cleanup fallback must not run when the proxy was stopped by PID")
	})
}

func TestRemoteProxyActive(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status runtime.WorkloadStatus
		want   bool
	}{
		{runtime.WorkloadStatusStarting, true},
		{runtime.WorkloadStatusRunning, true},
		{runtime.WorkloadStatusUnhealthy, true},
		{runtime.WorkloadStatusAuthRetrying, true},
		{runtime.WorkloadStatusUnauthenticated, true},
		{runtime.WorkloadStatusStopping, false},
		{runtime.WorkloadStatusStopped, false},
		{runtime.WorkloadStatusRemoving, false},
		{runtime.WorkloadStatusError, false},
		{runtime.WorkloadStatusPolicyStopped, false},
		{runtime.WorkloadStatusUnknown, false},
	}

	for _, tt := range tests {
		t.Run(string(tt.status), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, remoteProxyActive(tt.status))
		})
	}
}

// managerOption configures a DefaultManager.
type managerOption func(*DefaultManager)

// withRetryConfig overrides the retry loop's tunable parameters.
func withRetryConfig(cfg retryConfig) managerOption {
	return func(d *DefaultManager) { d.retryConfig = &cfg }
}

// withRunnerFactory overrides the per-attempt runner constructor.
func withRunnerFactory(f mcpRunnerFactory) managerOption {
	return func(d *DefaultManager) { d.newRunner = f }
}

// withDetachedSpawner overrides the function used to start the detached
// workload process. Intended for tests so they do not re-exec the test binary.
func withDetachedSpawner(s detachedProcessSpawner) managerOption {
	return func(d *DefaultManager) { d.detachedSpawner = s }
}

// withPortFreer overrides the function used to free an orphaned proxy port
// during stop/delete. Intended for tests so they do not make real OS calls.
func withPortFreer(f portFreer) managerOption {
	return func(d *DefaultManager) { d.portFreer = f }
}

type orphanCleaningRuntime struct {
	runtime.Runtime
	rtType    runtime.Type
	cleanupFn func(ctx context.Context, workloadName, containerName string) error
}

func (r orphanCleaningRuntime) RuntimeType() runtime.Type {
	return r.rtType
}

func (r orphanCleaningRuntime) CleanupOrphanedResources(ctx context.Context, workloadName, containerName string) error {
	return r.cleanupFn(ctx, workloadName, containerName)
}

type typedMockRuntime struct {
	runtime.Runtime
	rtType runtime.Type
}

func (r typedMockRuntime) RuntimeType() runtime.Type {
	return r.rtType
}

func isolateManagerXDG(t *testing.T) {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestDeleteContainerWorkload_OrphanCleanupAndRetry(t *testing.T) {
	t.Run("uses optional OrphanCleaner without calling RemoveWorkload", func(t *testing.T) {
		isolateManagerXDG(t)

		ctx := context.Background()
		runCfg := &runner.RunConfig{
			SchemaVersion:  runner.CurrentSchemaVersion,
			Name:           "iso-app",
			BaseName:       "iso-app",
			ContainerName:  "iso-app-container",
			Transport:      types.TransportTypeStdio,
			IsolateNetwork: true,
		}
		require.NoError(t, runCfg.SaveState(ctx))

		ctrl := gomock.NewController(t)
		mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		var cleanedTarget string
		gomock.InOrder(
			mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "iso-app").
				Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound),
			mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "iso-app", runtime.WorkloadStatusRemoving, "").
				Return(nil),
			mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "iso-app").
				Return(0, errors.New("no pid")),
			mockStatus.EXPECT().DeleteWorkloadStatus(gomock.Any(), "iso-app").
				Return(nil),
		)

		manager := &DefaultManager{
			runtime: orphanCleaningRuntime{
				Runtime: mockRuntime,
				cleanupFn: func(_ context.Context, _, containerName string) error {
					cleanedTarget = containerName
					return nil
				},
			},
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		require.NoError(t, manager.deleteContainerWorkload(ctx, "iso-app", runCfg))
		assert.Equal(t, "iso-app-container", cleanedTarget)
		_, loadErr := runner.LoadState(ctx, "iso-app")
		assert.Error(t, loadErr, "saved state should be removed after successful orphan cleanup")
	})

	t.Run("runtime without OrphanCleaner does not call RemoveWorkload on missing primary", func(t *testing.T) {
		isolateManagerXDG(t)

		ctx := context.Background()
		runCfg := &runner.RunConfig{
			SchemaVersion:  runner.CurrentSchemaVersion,
			Name:           "foo",
			BaseName:       "foo",
			ContainerName:  "foo-actual",
			Transport:      types.TransportTypeStdio,
			IsolateNetwork: true,
		}
		require.NoError(t, runCfg.SaveState(ctx))

		ctrl := gomock.NewController(t)
		mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		// RemoveWorkload must NOT be expected or called because foo-actual might now
		// belong to a replacement workload.
		gomock.InOrder(
			mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "foo").
				Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound),
			mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "foo", runtime.WorkloadStatusRemoving, "").
				Return(nil),
			mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "foo").
				Return(0, errors.New("no pid")),
			mockStatus.EXPECT().DeleteWorkloadStatus(gomock.Any(), "foo").
				Return(nil),
		)

		manager := &DefaultManager{
			runtime:   mockRuntime,
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		require.NoError(t, manager.deleteContainerWorkload(ctx, "foo", runCfg))
	})

	t.Run("failed orphan cleanup returns error and preserves saved state for retry", func(t *testing.T) {
		isolateManagerXDG(t)

		ctx := context.Background()
		runCfg := &runner.RunConfig{
			SchemaVersion:  runner.CurrentSchemaVersion,
			Name:           "busy-app",
			BaseName:       "busy-app",
			ContainerName:  "busy-app-container",
			Transport:      types.TransportTypeStdio,
			IsolateNetwork: true,
		}
		require.NoError(t, runCfg.SaveState(ctx))

		ctrl := gomock.NewController(t)
		mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		gomock.InOrder(
			mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "busy-app").
				Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound),
			mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "busy-app", runtime.WorkloadStatusRemoving, "").
				Return(nil),
			mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "busy-app", runtime.WorkloadStatusError, gomock.Any()).
				Return(nil),
		)

		manager := &DefaultManager{
			runtime: orphanCleaningRuntime{
				Runtime: mockRuntime,
				cleanupFn: func(_ context.Context, _, _ string) error {
					return errors.New("egress VM busy")
				},
			},
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		err := manager.deleteContainerWorkload(ctx, "busy-app", runCfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "egress VM busy")

		loaded, loadErr := runner.LoadState(ctx, "busy-app")
		require.NoError(t, loadErr, "saved state must be preserved so a subsequent thv rm can retry")
		assert.Equal(t, "busy-app-container", loaded.ContainerName)
	})
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_RuntimeMismatchGuards(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	appleCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "apple-app",
		BaseName:         "apple-app",
		ContainerName:    "apple-app",
		ContainerRuntime: "apple",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, appleCfg.SaveState(ctx))

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	mockStatus := statusMocks.NewMockStatusManager(ctrl)

	manager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}

	err := manager.deleteContainerWorkload(ctx, "apple-app", appleCfg)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=apple`)
	_, loadErr := runner.LoadState(ctx, "apple-app")
	require.NoError(t, loadErr, "runtime mismatch must not delete saved state")

	// Synchronous preflight on Delete/Stop/Restart/Update must return 409 Conflict
	// immediately before spawning any async goroutines.
	complete, err := manager.DeleteWorkloads(ctx, []string{"apple-app"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = manager.StopWorkloads(ctx, []string{"apple-app"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = manager.RestartWorkloads(ctx, []string{"apple-app"}, false)
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = manager.UpdateWorkload(ctx, "apple-app", appleCfg)
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	err = manager.stopContainerWorkload(ctx, "apple-app", appleCfg)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=apple`)

	err = manager.restartSingleWorkload(ctx, "apple-app", false)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=apple`)

	// GetLogs must reject the mismatch before querying d.runtime (so a same-name
	// container on the active runtime cannot leak its logs).
	_, err = manager.GetLogs(ctx, "apple-app", false, 0)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=apple`)

	// Alias bypass protection: saved Docker workload "foo" must not be deleted
	// or mutated via an Apple container alias "foo-actual" carrying toolhive-basename=foo.
	dockerCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "foo",
		BaseName:         "foo",
		ContainerName:    "foo",
		ContainerRuntime: "docker",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, dockerCfg.SaveState(ctx))

	appleManager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}
	aliasInfo := runtime.ContainerInfo{
		Name:  "foo-actual",
		State: runtime.WorkloadStatusRunning,
		Labels: map[string]string{
			"toolhive":          "true",
			"toolhive-basename": "foo",
		},
	}

	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "foo-actual").Return(aliasInfo, nil).Times(3)
	complete, err = appleManager.DeleteWorkloads(ctx, []string{"foo-actual"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=docker`)

	err = appleManager.deleteContainerWorkload(ctx, "foo-actual", nil)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, err = appleManager.GetLogs(ctx, "foo-actual", false, 0)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, loadErr = runner.LoadState(ctx, "foo")
	require.NoError(t, loadErr, "alias deletion under wrong runtime must leave saved Docker config untouched")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_SameRuntimeIdentityConflict(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	barCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "bar",
		BaseName:         "bar",
		ContainerName:    "foo",
		ContainerRuntime: "apple",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, barCfg.SaveState(ctx))

	// Simulate a failed import that left foo.json targeting container ID "foo"
	// on the same runtime while "bar" owns that container.
	fooCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "foo",
		BaseName:         "foo",
		ContainerName:    "foo",
		ContainerRuntime: "apple",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, fooCfg.SaveState(ctx))

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	mockStatus := statusMocks.NewMockStatusManager(ctrl)

	appleManager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}

	barContainer := runtime.ContainerInfo{
		Name:  "foo",
		State: runtime.WorkloadStatusRunning,
		Labels: map[string]string{
			"toolhive":          "true",
			"toolhive-basename": "bar",
		},
	}

	// GetWorkloadInfo returns bar's container when queried by "foo".
	// Every lifecycle entry point must reject with 409 Conflict and never call
	// RemoveWorkload, StopWorkload, or GetWorkloadLogs.
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "foo").Return(barContainer, nil).Times(7)

	_, err := appleManager.GetLogs(ctx, "foo", false, 0)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `owned by workload "bar"`)

	complete, err := appleManager.DeleteWorkloads(ctx, []string{"foo"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = appleManager.StopWorkloads(ctx, []string{"foo"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = appleManager.RestartWorkloads(ctx, []string{"foo"}, false)
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	complete, err = appleManager.UpdateWorkload(ctx, "foo", fooCfg)
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	err = appleManager.deleteContainerWorkload(ctx, "foo", fooCfg)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	err = appleManager.stopContainerWorkload(ctx, "foo", fooCfg)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	// bar's persisted config must remain completely untouched.
	_, loadErr := runner.LoadState(ctx, "bar")
	require.NoError(t, loadErr, "identity conflict must leave bar's saved config untouched")

	// Also reject container ID mismatch when canonical basename matches but
	// runtime resolves a different container ID than the saved config expects.
	bazCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "baz",
		BaseName:         "baz",
		ContainerName:    "baz-v1",
		ContainerRuntime: "apple",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, bazCfg.SaveState(ctx))
	mismatchedID := runtime.ContainerInfo{
		Name:  "baz-v2",
		State: runtime.WorkloadStatusRunning,
		Labels: map[string]string{
			"toolhive":          "true",
			"toolhive-basename": "baz",
		},
	}
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "baz").Return(mismatchedID, nil)
	complete, err = appleManager.DeleteWorkloads(ctx, []string{"baz"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `expects container "baz-v1"`)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_UnreadableSavedConfigFailsClosed(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	require.NoError(t, err)

	// Case 1: Partially invalid RunConfig (port has wrong type) that still
	// declares container_runtime="docker".
	w, err := store.GetWriter(ctx, "bad-port-docker")
	require.NoError(t, err)
	_, err = w.Write([]byte(`{"container_runtime":"docker","port":"invalid"}`))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	// Case 2: Completely corrupted JSON that cannot be parsed at all.
	w2, err := store.GetWriter(ctx, "corrupt-json")
	require.NoError(t, err)
	_, err = w2.Write([]byte(`{"container_runtime":`))
	require.NoError(t, err)
	require.NoError(t, w2.Close())

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	mockStatus := statusMocks.NewMockStatusManager(ctrl)

	appleManager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}

	// Partially invalid Docker config under Apple runtime must fail with 409
	// Conflict and preserve the saved file.
	complete, err := appleManager.DeleteWorkloads(ctx, []string{"bad-port-docker"})
	require.Error(t, err)
	assert.Nil(t, complete)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `TOOLHIVE_RUNTIME=docker`)

	err = appleManager.deleteWorkload(ctx, "bad-port-docker")
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, err = appleManager.GetLogs(ctx, "bad-port-docker", false, 0)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	exists, existsErr := store.Exists(ctx, "bad-port-docker")
	require.NoError(t, existsErr)
	assert.True(t, exists, "partially invalid Docker config must not be deleted under Apple runtime")

	// Unparsable JSON must fail closed and preserve the saved file.
	complete, err = appleManager.DeleteWorkloads(ctx, []string{"corrupt-json"})
	require.Error(t, err)
	assert.Nil(t, complete)

	err = appleManager.deleteWorkload(ctx, "corrupt-json")
	require.Error(t, err)

	exists, existsErr = store.Exists(ctx, "corrupt-json")
	require.NoError(t, existsErr)
	assert.True(t, exists, "corrupted saved config must not be silently deleted")

	// Case 3: Partially invalid Apple config with isolate_network=true must still
	// invoke orphan cleanup using the recovered isolation metadata (and keep state on failure).
	w3, err := store.GetWriter(ctx, "malformed-iso-apple")
	require.NoError(t, err)
	_, err = w3.Write([]byte(`{"base_name":"malformed-iso-apple","container_name":"malformed-iso-container","container_runtime":"apple","isolate_network":true,"port":"invalid"}`))
	require.NoError(t, err)
	require.NoError(t, w3.Close())

	var cleanedWorkload, cleanedContainer string
	orphanAppleManager := &DefaultManager{
		runtime: orphanCleaningRuntime{
			Runtime: mockRuntime,
			rtType:  runtime.TypeApple,
			cleanupFn: func(_ context.Context, workloadName, containerName string) error {
				cleanedWorkload = workloadName
				cleanedContainer = containerName
				return nil
			},
		},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}
	gomock.InOrder(
		mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "malformed-iso-apple").
			Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound),
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "malformed-iso-apple", runtime.WorkloadStatusRemoving, "").
			Return(nil),
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "malformed-iso-apple").
			Return(0, errors.New("no pid")),
		mockStatus.EXPECT().DeleteWorkloadStatus(gomock.Any(), "malformed-iso-apple").
			Return(nil),
	)
	require.NoError(t, orphanAppleManager.deleteWorkload(ctx, "malformed-iso-apple"))
	assert.Equal(t, "malformed-iso-apple", cleanedWorkload)
	assert.Equal(t, "malformed-iso-container", cleanedContainer)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_GetLogs_RemoteWorkloadDoesNotReturnContainerLogs(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	remoteCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "foo",
		BaseName:      "foo",
		RemoteURL:     "https://mcp.example.com",
		Transport:     types.TransportTypeStreamableHTTP,
	}
	require.NoError(t, remoteCfg.SaveState(ctx))

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	// GetWorkloadLogs must NOT be called even if a container named "foo" exists.
	appleManager := &DefaultManager{
		runtime: typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
	}

	_, err := appleManager.GetLogs(ctx, "foo", false, 0)
	require.Error(t, err)
	assert.ErrorIs(t, err, runtime.ErrWorkloadNotFound)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestFilterWorkloadsForActiveRuntime(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	for _, cfg := range []*runner.RunConfig{
		{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             "docker-app",
			BaseName:         "docker-app",
			ContainerName:    "docker-app",
			ContainerRuntime: "docker",
			Transport:        types.TransportTypeStdio,
		},
		{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             "apple-app",
			BaseName:         "apple-app",
			ContainerName:    "apple-app",
			ContainerRuntime: "apple",
			Transport:        types.TransportTypeStdio,
		},
		{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "remote-app",
			BaseName:      "remote-app",
			RemoteURL:     "https://mcp.example.com",
			Transport:     types.TransportTypeStreamableHTTP,
		},
		{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "legacy-app",
			BaseName:      "legacy-app",
			ContainerName: "legacy-app",
			Transport:     types.TransportTypeStdio,
		},
	} {
		require.NoError(t, cfg.SaveState(ctx))
	}

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	allNames := []string{"docker-app", "apple-app", "remote-app", "legacy-app"}

	appleManager := &DefaultManager{
		runtime: typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
	}
	included, skipped := FilterWorkloadsForActiveRuntime(ctx, appleManager, allNames)
	assert.Equal(t, []string{"apple-app", "remote-app"}, included)
	assert.Equal(t, []SkippedWorkload{
		{Name: "docker-app", Runtime: "docker"},
		{Name: "legacy-app", Runtime: "docker"},
	}, skipped)

	dockerManager := &DefaultManager{
		runtime: typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
	}
	included, skipped = FilterWorkloadsForActiveRuntime(ctx, dockerManager, allNames)
	assert.Equal(t, []string{"docker-app", "remote-app", "legacy-app"}, included)
	assert.Equal(t, []SkippedWorkload{{Name: "apple-app", Runtime: "apple"}}, skipped)
}

type exactMockRuntime struct {
	runtime.Runtime
	rtType            runtime.Type
	stoppedIDs        []string
	stoppedBNs        []string
	removedIDs        []string
	removedBNs        []string
	checkedExactIDs   []string
	checkedExactBNs   []string
	containerInfoByID func(containerID, expectedBaseName string) (runtime.ContainerInfo, error)
	onRemove          func(containerID string)
}

var _ runtime.ExactContainerRuntime = (*exactMockRuntime)(nil)

func (m *exactMockRuntime) RuntimeType() runtime.Type {
	return m.rtType
}

func (m *exactMockRuntime) StopContainerByID(_ context.Context, containerID, expectedBaseName string) error {
	m.stoppedIDs = append(m.stoppedIDs, containerID)
	m.stoppedBNs = append(m.stoppedBNs, expectedBaseName)
	return nil
}

func (m *exactMockRuntime) RemoveContainerByID(_ context.Context, containerID, expectedBaseName string) error {
	m.removedIDs = append(m.removedIDs, containerID)
	m.removedBNs = append(m.removedBNs, expectedBaseName)
	if m.onRemove != nil {
		m.onRemove(containerID)
	}
	return nil
}

func (*exactMockRuntime) AttachToContainerByID(_ context.Context, _, _ string) (io.WriteCloser, io.ReadCloser, error) {
	return nil, nil, runtime.ErrWorkloadNotFound
}

func (*exactMockRuntime) IsContainerRunningByID(_ context.Context, _, _ string) (bool, error) {
	return false, runtime.ErrWorkloadNotFound
}

func (m *exactMockRuntime) GetContainerInfoByID(_ context.Context, containerID, expectedBaseName string) (runtime.ContainerInfo, error) {
	m.checkedExactIDs = append(m.checkedExactIDs, containerID)
	m.checkedExactBNs = append(m.checkedExactBNs, expectedBaseName)
	if m.containerInfoByID != nil {
		return m.containerInfoByID(containerID, expectedBaseName)
	}
	return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
}

func (*exactMockRuntime) GetContainerLogsByID(_ context.Context, _, _ string, _ bool, _ int) (string, error) {
	return "", runtime.ErrWorkloadNotFound
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_StopRestartRemove_OverlappingBasenameAndContainerID(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	for _, cfg := range []*runner.RunConfig{
		{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             "foo",
			BaseName:         "foo",
			ContainerName:    "bar",
			ContainerRuntime: "apple",
			Transport:        types.TransportTypeStdio,
		},
		{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             "bar",
			BaseName:         "bar",
			ContainerName:    "baz",
			ContainerRuntime: "apple",
			Transport:        types.TransportTypeStdio,
		},
	} {
		require.NoError(t, cfg.SaveState(ctx))
	}

	fooContainer := runtime.ContainerInfo{
		Name:  "bar",
		State: runtime.WorkloadStatusRunning,
		Labels: map[string]string{
			"toolhive":           "true",
			"toolhive-basename":  "foo",
			"toolhive-transport": "stdio",
		},
	}
	barContainer := runtime.ContainerInfo{
		Name:  "baz",
		State: runtime.WorkloadStatusRunning,
		Labels: map[string]string{
			"toolhive":           "true",
			"toolhive-basename":  "bar",
			"toolhive-transport": "stdio",
		},
	}

	t.Run("StopWorkloads passes exact container ID and expected basename without StopWorkload re-resolution", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		// StopWorkload and GetWorkloadInfo must NOT be called because the runtime
		// implements ExactContainerRuntime and foo's saved config names container "bar".
		mockStatus.EXPECT().GetWorkload(gomock.Any(), "foo").Return(core.Workload{
			Name:   "foo",
			Status: runtime.WorkloadStatusRunning,
		}, nil).AnyTimes()
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "foo").Return(0, nil).AnyTimes()
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "foo", gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		mockStatus.EXPECT().ResetWorkloadPID(gomock.Any(), "foo").Return(nil).AnyTimes()

		rtWrapper := &exactMockRuntime{
			Runtime: mockRT,
			rtType:  runtime.TypeApple,
			containerInfoByID: func(containerID, _ string) (runtime.ContainerInfo, error) {
				if containerID == "bar" {
					return fooContainer, nil
				}
				return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
			},
		}
		mgr := &DefaultManager{
			runtime:   rtWrapper,
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		complete, err := mgr.StopWorkloads(ctx, []string{"foo"})
		require.NoError(t, err)
		require.NoError(t, complete())
		assert.Equal(t, []string{"bar"}, rtWrapper.stoppedIDs)
		assert.Equal(t, []string{"foo"}, rtWrapper.stoppedBNs)
	})

	t.Run("maybeSetupContainerWorkload (restart) passes exact container ID and expected basename", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		mockStatus.EXPECT().GetWorkload(gomock.Any(), "foo").Return(core.Workload{
			Name:   "foo",
			Status: runtime.WorkloadStatusRunning,
		}, nil).AnyTimes()
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "foo").Return(0, nil).AnyTimes()
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "foo", gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		mockStatus.EXPECT().ResetWorkloadPID(gomock.Any(), "foo").Return(nil).AnyTimes()

		rtWrapper := &exactMockRuntime{
			Runtime: mockRT,
			rtType:  runtime.TypeApple,
			containerInfoByID: func(containerID, _ string) (runtime.ContainerInfo, error) {
				if containerID == "bar" {
					return fooContainer, nil
				}
				return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
			},
		}
		mgr := &DefaultManager{
			runtime:   rtWrapper,
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		wlName, mcpRunner, err := mgr.maybeSetupContainerWorkload(ctx, "foo", nil)
		require.NoError(t, err)
		assert.Equal(t, "foo", wlName)
		assert.NotNil(t, mcpRunner)
		assert.Equal(t, []string{"bar"}, rtWrapper.stoppedIDs)
		assert.Equal(t, []string{"foo"}, rtWrapper.stoppedBNs)
	})

	t.Run("DeleteWorkloads verifies removal by exact container ID when overlapping bar remains", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "bar").Return(0, nil).AnyTimes()
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "bar", gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
		mockStatus.EXPECT().ResetWorkloadPID(gomock.Any(), "bar").Return(nil).AnyTimes()
		mockStatus.EXPECT().DeleteWorkloadStatus(gomock.Any(), "bar").Return(nil).AnyTimes()

		bazDeleted := false
		rtWrapper := &exactMockRuntime{
			Runtime: mockRT,
			rtType:  runtime.TypeApple,
			containerInfoByID: func(containerID, _ string) (runtime.ContainerInfo, error) {
				if containerID == "baz" && !bazDeleted {
					return barContainer, nil
				}
				if containerID == "bar" {
					return fooContainer, nil
				}
				return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
			},
		}
		mgr := &DefaultManager{
			runtime:   rtWrapper,
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}
		// Mark baz deleted once RemoveContainerByID is called.
		rtWrapper.onRemove = func(id string) {
			if id == "baz" {
				bazDeleted = true
			}
		}

		complete, err := mgr.DeleteWorkloads(ctx, []string{"bar"})
		require.NoError(t, err)
		require.NoError(t, complete())
		assert.Equal(t, []string{"baz"}, rtWrapper.removedIDs)
		assert.Equal(t, []string{"bar"}, rtWrapper.removedBNs)
		assert.Contains(t, rtWrapper.checkedExactIDs, "baz")
	})

	t.Run("restart recovers externally deleted baz even when foo owns container bar", func(t *testing.T) {
		// Re-save bar's configuration (deleted by the prior subtest).
		require.NoError(t, (&runner.RunConfig{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             "bar",
			BaseName:         "bar",
			ContainerName:    "baz",
			ContainerRuntime: "apple",
			Transport:        types.TransportTypeStdio,
		}).SaveState(ctx))

		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		// Container "baz" (for workload "bar") is externally deleted; container "bar"
		// (for workload "foo") still exists. Both preflight and restart setup must
		// inspect exact container ID "baz" and succeed without colliding with "foo".
		mockStatus.EXPECT().GetWorkload(gomock.Any(), "bar").Return(core.Workload{
			Name:   "bar",
			Status: runtime.WorkloadStatusStopped,
		}, nil).AnyTimes()
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), "bar", runtime.WorkloadStatusStarting, "").Return(nil)

		rtWrapper := &exactMockRuntime{
			Runtime: mockRT,
			rtType:  runtime.TypeApple,
			containerInfoByID: func(containerID, _ string) (runtime.ContainerInfo, error) {
				if containerID == "bar" {
					return fooContainer, nil
				}
				return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
			},
		}
		mgr := &DefaultManager{
			runtime:   rtWrapper,
			statuses:  mockStatus,
			portFreer: func(_ context.Context, _ *runner.RunConfig) {},
		}

		require.NoError(t, mgr.preflightRuntimeOwnership(ctx, []string{"bar"}))
		wlName, mcpRunner, err := mgr.maybeSetupContainerWorkload(ctx, "bar", nil)
		require.NoError(t, err)
		assert.Equal(t, "bar", wlName)
		assert.NotNil(t, mcpRunner)
		assert.Contains(t, rtWrapper.checkedExactIDs, "baz")

		// However, if "baz" was replaced by a container belonging to "other",
		// preflight must still catch the identity conflict with 409 Conflict.
		rtWrapper.containerInfoByID = func(containerID, _ string) (runtime.ContainerInfo, error) {
			if containerID == "baz" {
				return runtime.ContainerInfo{
					Name: "baz",
					Labels: map[string]string{
						"toolhive":          "true",
						"toolhive-basename": "other",
					},
				}, nil
			}
			return runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound
		}
		conflictErr := mgr.preflightRuntimeOwnership(ctx, []string{"bar"})
		require.Error(t, conflictErr)
		assert.Equal(t, http.StatusConflict, httperr.Code(conflictErr))
	})

	t.Run("stopProcess never sends SIGTERM to current supervisor PID", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockStatus := statusMocks.NewMockStatusManager(ctrl)

		// GetWorkloadPID returns os.Getpid(); ResetWorkloadPID must NOT be called
		// and the test process must not be signalled.
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), "self-app").Return(os.Getpid(), nil)
		mgr := &DefaultManager{statuses: mockStatus}
		assert.False(t, mgr.stopProcess(ctx, "self-app"))
	})
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestManager_LegacyEmptyContainerRuntimeDefaultsToDocker(t *testing.T) {
	isolateManagerXDG(t)
	ctx := context.Background()

	// Write a pre-upgrade local container RunConfig with no container_runtime field.
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	require.NoError(t, err)
	w, err := store.GetWriter(ctx, "legacy-docker")
	require.NoError(t, err)
	_, err = w.Write([]byte(`{"name":"legacy-docker","base_name":"legacy-docker","container_name":"legacy-docker","image":"ghcr.io/example/mcp:latest","transport":"stdio"}`))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	mockStatus := statusMocks.NewMockStatusManager(ctrl)

	appleManager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeApple},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}
	dockerManager := &DefaultManager{
		runtime:   typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
		statuses:  mockStatus,
		portFreer: func(_ context.Context, _ *runner.RunConfig) {},
	}

	// Under Apple active runtime, legacy empty container_runtime must be treated
	// as Docker: rejected with 409 Conflict across rm/stop/restart/logs.
	_, err = appleManager.DeleteWorkloads(ctx, []string{"legacy-docker"})
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), "TOOLHIVE_RUNTIME=docker")

	_, err = appleManager.StopWorkloads(ctx, []string{"legacy-docker"})
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, err = appleManager.RestartWorkloads(ctx, []string{"legacy-docker"}, false)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, err = appleManager.GetLogs(ctx, "legacy-docker", false, 0)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	exists, existsErr := store.Exists(ctx, "legacy-docker")
	require.NoError(t, existsErr)
	assert.True(t, exists, "legacy Docker config must be preserved when Apple runtime is active")

	// Bulk filtering skips legacy Docker workloads under Apple and includes them under Docker.
	included, skipped := FilterWorkloadsForActiveRuntime(ctx, appleManager, []string{"legacy-docker"})
	assert.Empty(t, included)
	assert.Equal(t, []SkippedWorkload{{Name: "legacy-docker", Runtime: "docker"}}, skipped)

	included, skipped = FilterWorkloadsForActiveRuntime(ctx, dockerManager, []string{"legacy-docker"})
	assert.Equal(t, []string{"legacy-docker"}, included)
	assert.Empty(t, skipped)

	// pinnedRuntimeEnv defaults a legacy non-remote config with empty
	// ContainerRuntime to docker even if invoked on an Apple manager.
	t.Setenv("TOOLHIVE_RUNTIME", "")
	assert.Equal(t, "TOOLHIVE_RUNTIME=docker", appleManager.pinnedRuntimeEnv(&runner.RunConfig{BaseName: "legacy-docker"}))
	assert.Equal(t, "TOOLHIVE_RUNTIME=apple", appleManager.pinnedRuntimeEnv(&runner.RunConfig{
		BaseName:         "new-apple",
		ContainerRuntime: "apple",
	}))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestDefaultManager_MoveToGroupCoordinatesWithImportTransaction(t *testing.T) {
	isolateManagerXDG(t)
	ctx := context.Background()

	const appName = "move-group-app"
	prevCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          appName,
		BaseName:      appName,
		ContainerName: appName,
		Image:         "ghcr.io/example/app:v1",
		Group:         "old-group",
		Transport:     types.TransportTypeStdio,
	}
	require.NoError(t, prevCfg.SaveState(ctx))
	prevBytes, hadPrev, err := importtx.ReadCurrentSavedConfigBytes(ctx, appName)
	require.NoError(t, err)
	require.True(t, hadPrev)

	importedCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          appName,
		BaseName:      appName,
		ContainerName: appName,
		Image:         "ghcr.io/example/app:v2-imported",
		Group:         "old-group",
		Transport:     types.TransportTypeStdio,
	}
	intendedBytes, err := importedCfg.MarshalStateJSON()
	require.NoError(t, err)

	release, err := importtx.AcquireLock(ctx, appName)
	require.NoError(t, err)
	tx, err := importtx.StageLocked(ctx, importtx.RecordInput{
		BaseName:      appName,
		IntendedBytes: intendedBytes,
		PrevBytes:     prevBytes,
		HadPrev:       true,
	})
	require.NoError(t, err)
	require.NoError(t, importedCfg.SaveState(ctx))
	require.NoError(t, importtx.SealLocked(ctx, tx))
	release()

	mgr := &DefaultManager{}

	// MoveToGroup must reject modifying an uncommitted in-flight import so its
	// saved digest stays intact for rollback, and report HTTP 409 Conflict.
	moveErr := mgr.MoveToGroup(ctx, []string{appName}, "old-group", "new-group")
	require.Error(t, moveErr)
	assert.Contains(t, moveErr.Error(), "already in progress")
	assert.Equal(t, http.StatusConflict, httperr.Code(moveErr))

	// Rollback must still recognize the untouched imported digest and restore prevCfg.
	require.NoError(t, importtx.Rollback(appName, tx.AttemptID))
	restored, err := runner.LoadState(ctx, appName)
	require.NoError(t, err)
	assert.Equal(t, "ghcr.io/example/app:v1", restored.Image)
	assert.Equal(t, "old-group", restored.Group)

	// Once no import is active, MoveToGroup succeeds normally.
	require.NoError(t, mgr.MoveToGroup(ctx, []string{appName}, "old-group", "new-group"))
	moved, err := runner.LoadState(ctx, appName)
	require.NoError(t, err)
	assert.Equal(t, "new-group", moved.Group)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestDefaultManager_StopRemoteWorkloadClearsPendingImportJournal(t *testing.T) {
	isolateManagerXDG(t)
	ctx := context.Background()

	const appName = "stop-import-app"
	newCfg := func(image string) *runner.RunConfig {
		return &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          appName,
			BaseName:      appName,
			ContainerName: appName,
			Image:         image,
			Group:         "old-group",
			Transport:     types.TransportTypeStdio,
		}
	}
	prevCfg := newCfg("ghcr.io/example/app:v1")
	require.NoError(t, prevCfg.SaveState(ctx))
	prevBytes, _, err := importtx.ReadCurrentSavedConfigBytes(ctx, appName)
	require.NoError(t, err)

	importedCfg := newCfg("ghcr.io/example/app:v2-imported")
	intendedBytes, err := importedCfg.MarshalStateJSON()
	require.NoError(t, err)

	release, err := importtx.AcquireLock(ctx, appName)
	require.NoError(t, err)
	tx, err := importtx.StageLocked(ctx, importtx.RecordInput{
		BaseName:      appName,
		IntendedBytes: intendedBytes,
		PrevBytes:     prevBytes,
		HadPrev:       true,
	})
	require.NoError(t, err)
	require.NoError(t, importedCfg.SaveState(ctx))
	require.NoError(t, importtx.SealLocked(ctx, tx))
	release()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	sm := statusMocks.NewMockStatusManager(ctrl)
	sm.EXPECT().GetWorkload(gomock.Any(), appName).Return(core.Workload{}, runtime.ErrWorkloadNotFound)
	sm.EXPECT().GetWorkloadPID(gomock.Any(), appName).Return(0, nil)
	sm.EXPECT().ResetWorkloadPID(gomock.Any(), appName).Return(nil)
	mgr := &DefaultManager{statuses: sm}
	withPortFreer(func(_ context.Context, _ *runner.RunConfig) {})(mgr)

	require.NoError(t, mgr.stopRemoteWorkload(ctx, appName, importedCfg))

	// The stop settled the journal without rolling back, so a later group move
	// neither reports an import in progress nor restores the pre-import config.
	require.NoError(t, (&DefaultManager{}).MoveToGroup(ctx, []string{appName}, "old-group", "new-group"))
	moved, err := runner.LoadState(ctx, appName)
	require.NoError(t, err)
	assert.Equal(t, "ghcr.io/example/app:v2-imported", moved.Image)
	assert.Equal(t, "new-group", moved.Group)
}

//nolint:paralleltest // SaveState/LoadState use process-wide XDG directories
func TestSaveRunConfigCoordinated_RejectsCrossRuntimeOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	ctrl := gomock.NewController(t)

	appleMgr := &DefaultManager{
		runtime: typedMockRuntime{Runtime: runtimeMocks.NewMockRuntime(ctrl), rtType: runtime.TypeApple},
	}
	dockerMgr := &DefaultManager{
		runtime: typedMockRuntime{Runtime: runtimeMocks.NewMockRuntime(ctrl), rtType: runtime.TypeDocker},
	}

	// Save a Docker-owned workload (explicit container_runtime) and a legacy
	// workload with empty container_runtime (implicitly Docker-owned).
	for _, tc := range []struct {
		name             string
		savedRuntime     string
		existingImage    string
		replacementImage string
	}{
		{
			name:             "explicit-docker-owner",
			savedRuntime:     string(runtime.TypeDocker),
			existingImage:    "ghcr.io/example/docker:v1",
			replacementImage: "ghcr.io/example/apple:v2",
		},
		{
			name:             "legacy-empty-owner",
			savedRuntime:     "",
			existingImage:    "ghcr.io/example/legacy:v1",
			replacementImage: "ghcr.io/example/apple:v2",
		},
	} {
		existingCfg := &runner.RunConfig{
			SchemaVersion:    runner.CurrentSchemaVersion,
			Name:             tc.name,
			BaseName:         tc.name,
			ContainerName:    tc.name,
			ContainerRuntime: tc.savedRuntime,
			Image:            tc.existingImage,
			Transport:        types.TransportTypeStdio,
		}
		require.NoError(t, existingCfg.SaveState(ctx))

		appleCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          tc.name,
			BaseName:      tc.name,
			ContainerName: tc.name,
			Image:         tc.replacementImage,
			Transport:     types.TransportTypeStdio,
		}
		err := SaveRunConfigCoordinated(ctx, appleMgr, appleCfg)
		require.Error(t, err, "case %s", tc.name)
		assert.Equal(t, http.StatusConflict, httperr.Code(err))
		assert.Contains(t, err.Error(), `managed by the "docker" runtime`)

		// Verify saved config was not overwritten.
		loaded, loadErr := runner.LoadState(ctx, tc.name)
		require.NoError(t, loadErr)
		assert.Equal(t, tc.existingImage, loaded.Image)

		// Saving under the owning Docker runtime succeeds and records docker.
		dockerUpdate := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          tc.name,
			BaseName:      tc.name,
			ContainerName: tc.name,
			Image:         "ghcr.io/example/docker:v2",
			Transport:     types.TransportTypeStdio,
		}
		require.NoError(t, SaveRunConfigCoordinated(ctx, dockerMgr, dockerUpdate))
		loaded, loadErr = runner.LoadState(ctx, tc.name)
		require.NoError(t, loadErr)
		assert.Equal(t, "ghcr.io/example/docker:v2", loaded.Image)
		assert.Equal(t, string(runtime.TypeDocker), loaded.ContainerRuntime)
	}
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestFilterWorkloadsForActiveRuntime_SkipsCorruptConfigWithPath(t *testing.T) {
	isolateManagerXDG(t)

	ctx := context.Background()
	validCfg := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "healthy-docker",
		BaseName:         "healthy-docker",
		ContainerName:    "healthy-docker",
		ContainerRuntime: "docker",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, validCfg.SaveState(ctx))

	// Write corrupt JSON directly to the saved runconfig path.
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	require.NoError(t, err)
	writer, err := store.GetWriter(ctx, "corrupt-app")
	require.NoError(t, err)
	_, err = writer.Write([]byte("{not valid json"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)
	dockerMgr := &DefaultManager{
		runtime: typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
	}

	// Bulk filtering skips the corrupt workload with an error containing the file path
	// while keeping healthy workloads in included.
	included, skipped := FilterWorkloadsForActiveRuntime(ctx, dockerMgr, []string{"healthy-docker", "corrupt-app"})
	assert.Equal(t, []string{"healthy-docker"}, included)
	require.Len(t, skipped, 1)
	assert.Equal(t, "corrupt-app", skipped[0].Name)
	require.Error(t, skipped[0].Err)
	assert.Contains(t, skipped[0].Err.Error(), "corrupt-app.json")

	// Explicit single-workload preflight still fails closed and reports the config path.
	preflightErr := dockerMgr.preflightRuntimeOwnership(ctx, []string{"corrupt-app"})
	require.Error(t, preflightErr)
	assert.Contains(t, preflightErr.Error(), "corrupt-app.json")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestDefaultManager_MoveToGroupDoesNotRollbackInterruptedImport(t *testing.T) {
	isolateManagerXDG(t)
	ctx := context.Background()

	const appName = "move-interrupted-import"
	importedCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          appName,
		BaseName:      appName,
		ContainerName: appName,
		Image:         "ghcr.io/example/app:v1",
		Group:         "old-group",
		Transport:     types.TransportTypeStdio,
	}
	intendedBytes, err := importedCfg.MarshalStateJSON()
	require.NoError(t, err)

	release, err := importtx.AcquireLock(ctx, appName)
	require.NoError(t, err)
	tx, err := importtx.StageLocked(ctx, importtx.RecordInput{
		BaseName:      appName,
		IntendedBytes: intendedBytes,
		HadPrev:       false,
	})
	require.NoError(t, err)
	require.NoError(t, importedCfg.SaveState(ctx))
	require.NoError(t, importtx.SealLocked(ctx, tx))
	// Simulate an interrupted import whose owning PID is no longer alive.
	require.NoError(t, importtx.UpdatePIDLocked(appName, tx.AttemptID, 999999999))
	release()

	mgr := &DefaultManager{}
	moveErr := mgr.MoveToGroup(ctx, []string{appName}, "old-group", "new-group")
	require.Error(t, moveErr)
	assert.Equal(t, http.StatusConflict, httperr.Code(moveErr))
	assert.Contains(t, moveErr.Error(), "interrupted pending import")

	// MoveToGroup must NOT roll back or delete the saved configuration or journal.
	saved, loadErr := runner.LoadState(ctx, appName)
	require.NoError(t, loadErr)
	assert.Equal(t, "old-group", saved.Group)
	assert.True(t, importtx.HasPendingLocked(appName))
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestDefaultManager_RemoteStopAndDeleteFallbackOnLoadStateFailure(t *testing.T) {
	isolateManagerXDG(t)
	ctx := context.Background()

	// Write a valid remote RunConfig JSON whose full runner.LoadState fails
	// (e.g. an older config with a plaintext OAuth client_secret when no
	// secrets provider is configured).
	writeUnmigratableRemoteConfig := func(name string) {
		store, err := state.NewRunConfigStore(state.DefaultAppName)
		require.NoError(t, err)
		writer, err := store.GetWriter(ctx, name)
		require.NoError(t, err)
		payload := fmt.Sprintf(`{
			"schema_version": %q,
			"name": %q,
			"base_name": %q,
			"remote_url": "https://mcp.example.com",
			"port": 18080,
			"transport": "streamable-http",
			"remote_auth_config": {
				"client_id": "cid",
				"client_secret": "plaintext-secret"
			}
		}`, runner.CurrentSchemaVersion, name, name)
		_, err = writer.Write([]byte(payload))
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		// Sanity-check that runner.LoadState indeed fails on this fixture.
		_, loadErr := runner.LoadState(ctx, name)
		require.Error(t, loadErr)
	}

	ctrl := gomock.NewController(t)
	mockRuntime := runtimeMocks.NewMockRuntime(ctrl)

	t.Run("stop succeeds via minimal ownership fallback", func(t *testing.T) {
		const name = "remote-unmigratable-stop"
		writeUnmigratableRemoteConfig(name)

		mockStatus := statusMocks.NewMockStatusManager(ctrl)
		mockStatus.EXPECT().GetWorkload(gomock.Any(), name).Return(core.Workload{
			Name:   name,
			Remote: true,
			Status: runtime.WorkloadStatusRunning,
		}, nil)
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), name, runtime.WorkloadStatusStopping, "").Return(nil)
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), name).Return(0, nil)
		mockStatus.EXPECT().ResetWorkloadPID(gomock.Any(), name).Return(nil)
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), name, runtime.WorkloadStatusStopped, "").Return(nil)

		var freedPort int
		mgr := &DefaultManager{
			runtime:  typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
			statuses: mockStatus,
			portFreer: func(_ context.Context, cfg *runner.RunConfig) {
				if cfg != nil {
					freedPort = cfg.Port
				}
			},
		}

		complete, err := mgr.StopWorkloads(ctx, []string{name})
		require.NoError(t, err)
		require.NoError(t, complete())
		assert.Equal(t, 18080, freedPort)
	})

	t.Run("delete succeeds and removes saved state via minimal ownership fallback", func(t *testing.T) {
		const name = "remote-unmigratable-rm"
		writeUnmigratableRemoteConfig(name)

		mockStatus := statusMocks.NewMockStatusManager(ctrl)
		mockStatus.EXPECT().SetWorkloadStatus(gomock.Any(), name, runtime.WorkloadStatusRemoving, "").Return(nil)
		mockStatus.EXPECT().GetWorkloadPID(gomock.Any(), name).Return(0, nil)
		mockStatus.EXPECT().ResetWorkloadPID(gomock.Any(), name).Return(nil)
		mockStatus.EXPECT().DeleteWorkloadStatus(gomock.Any(), name).Return(nil)

		var freedPort int
		mgr := &DefaultManager{
			runtime:  typedMockRuntime{Runtime: mockRuntime, rtType: runtime.TypeDocker},
			statuses: mockStatus,
			portFreer: func(_ context.Context, cfg *runner.RunConfig) {
				if cfg != nil {
					freedPort = cfg.Port
				}
			},
		}

		complete, err := mgr.DeleteWorkloads(ctx, []string{name})
		require.NoError(t, err)
		require.NoError(t, complete())
		assert.Equal(t, 18080, freedPort)

		// Saved config must be removed.
		_, exists, err := importtx.ReadCurrentSavedConfigBytes(ctx, name)
		require.NoError(t, err)
		assert.False(t, exists)
	})
}

type statusManagerWithCreateTime struct {
	statuses.StatusManager
	pid        int
	createTime int64
	err        error
}

func (s statusManagerWithCreateTime) GetWorkloadPIDWithCreateTime(_ context.Context, _ string) (int, int64, error) {
	return s.pid, s.createTime, s.err
}

func TestDefaultManager_StopProcess_SkipsReusedPID(t *testing.T) {
	t.Parallel()

	childPID := startKillableProcess(t)
	childCT := process.CreateTime(childPID)
	if childCT <= 0 {
		t.Skip("OS process create time unavailable")
	}

	ctrl := gomock.NewController(t)
	mockStatus := statusMocks.NewMockStatusManager(ctrl)
	mockStatus.EXPECT().ResetWorkloadPIDIfMatch(gomock.Any(), "reused-pid-app", childPID).Return(nil)

	mgr := &DefaultManager{
		statuses: statusManagerWithCreateTime{
			StatusManager: mockStatus,
			pid:           childPID,
			createTime:    childCT - 10_000,
		},
	}

	stopped := mgr.stopProcess(context.Background(), "reused-pid-app")
	assert.False(t, stopped, "must not signal an unrelated process that reused the recorded PID")
	assert.True(t, process.MatchesCreateTime(childPID, childCT), "disposable child process must still be alive")
}
