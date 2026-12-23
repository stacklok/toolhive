// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package statuses

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	rtmocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/core"
	stateMocks "github.com/stacklok/toolhive/pkg/state/mocks"
)

const (
	// testWorkloadWithSlash is a test workload name containing slashes
	testWorkloadWithSlash = "test/workload"
)

// newTestFileStatusManager creates a fileStatusManager for testing with proper initialization
func newTestFileStatusManager(t *testing.T, ctrl *gomock.Controller) (*fileStatusManager, *rtmocks.MockRuntime, *stateMocks.MockStore) {
	t.Helper()
	tempDir := t.TempDir()
	mockRuntime := rtmocks.NewMockRuntime(ctrl)
	mockRunConfigStore := stateMocks.NewMockStore(ctrl)

	manager := &fileStatusManager{
		baseDir:        tempDir,
		runtime:        mockRuntime,
		runConfigStore: mockRunConfigStore,
	}

	return manager, mockRuntime, mockRunConfigStore
}

func TestFileStatusManager_SetWorkloadStatus_Create(t *testing.T) {
	t.Parallel()
	// Create temporary directory for tests
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Test creating a new workload status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Verify file was created
	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.FileExists(t, statusFile)

	// Verify file contents
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusStarting, statusFileData.Status)
	assert.Empty(t, statusFileData.StatusContext)
	assert.False(t, statusFileData.CreatedAt.IsZero())
	assert.False(t, statusFileData.UpdatedAt.IsZero())
}

func TestFileStatusManager_SetWorkloadStatus_Update(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create workload first time
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Create again - should just update, not fail
	err = manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "updated")
	assert.NoError(t, err)
}

func TestFileStatusManager_GetWorkload(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "test-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "test-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Mock runtime to return error for fallback case (in case file is not found)
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "test-workload").Return(rt.ContainerInfo{}, errors.New("workload not found")).AnyTimes()

	// Get the workload (no runtime call expected for starting workload)
	workload, err := manager.GetWorkload(ctx, "test-workload")
	require.NoError(t, err)
	assert.Equal(t, "test-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusStarting, workload.Status)
	assert.Empty(t, workload.StatusContext)
}

func TestFileStatusManager_GetWorkloadSlashes(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	workloadName := testWorkloadWithSlash

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), workloadName).Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), workloadName).DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "` + testWorkloadWithSlash + `", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Mock runtime to return error for fallback case (in case file is not found)
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(rt.ContainerInfo{}, errors.New("workload not found")).AnyTimes()

	// Get the workload (no runtime call expected for starting workload)
	workload, err := manager.GetWorkload(ctx, workloadName)
	require.NoError(t, err)
	assert.Equal(t, workloadName, workload.Name)
	assert.Equal(t, rt.WorkloadStatusStarting, workload.Status)
	assert.Empty(t, workload.StatusContext)
}

func TestFileStatusManager_GetWorkload_NotFound(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store to return not-found for GetReader (not a remote workload)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "non-existent").Return(nil, httperr.WithCode(errors.New("not found"), http.StatusNotFound)).AnyTimes()

	// Mock runtime to return error for non-existent workload
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "non-existent").Return(rt.ContainerInfo{}, errors.New("workload not found in runtime"))

	// Try to get workload for non-existent workload - should now fall back to runtime
	_, err := manager.GetWorkload(ctx, "non-existent")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "workload not found in runtime")
}

func TestFileStatusManager_GetWorkload_RuntimeFallback(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store to return not-found for GetReader (not a remote workload)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "runtime-only-workload").Return(nil, httperr.WithCode(errors.New("not found"), http.StatusNotFound)).AnyTimes()

	// Mock runtime to return a workload when file doesn't exist
	info := rt.ContainerInfo{
		Name:    "runtime-only-workload",
		Image:   "test-image:latest",
		Status:  "running",
		State:   rt.WorkloadStatusRunning,
		Created: time.Now(),
		Labels: map[string]string{
			"toolhive":           "true",
			"toolhive-name":      "runtime-only-workload",
			"toolhive-transport": "sse",
			"toolhive-port":      "8080",
			"toolhive-tool-type": "mcp",
		},
	}
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "runtime-only-workload").Return(info, nil)

	// Get workload that exists only in runtime
	workload, err := manager.GetWorkload(ctx, "runtime-only-workload")
	require.NoError(t, err)
	assert.Equal(t, "runtime-only-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusRunning, workload.Status)
	assert.Equal(t, "test-image:latest", workload.Package)
}

func TestFileStatusManager_GetWorkload_FileAndRuntimeCombination(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "running-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "running-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "running-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a workload status file and set it to running
	err := manager.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)
	err = manager.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Mock runtime to return detailed info for running workload
	info := rt.ContainerInfo{
		Name:    "running-workload",
		Image:   "test-image:latest",
		Status:  "Up 5 minutes",
		State:   rt.WorkloadStatusRunning,
		Created: time.Now(),
		Labels: map[string]string{
			"toolhive":           "true",
			"toolhive-name":      "running-workload",
			"toolhive-transport": "sse",
			"toolhive-port":      "8080",
			"toolhive-tool-type": "mcp",
			"custom-label":       "value1",
		},
	}
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), "running-workload").Return(info, nil)

	// Get workload - should combine file status with runtime info
	workload, err := manager.GetWorkload(ctx, "running-workload")
	require.NoError(t, err)

	// Should preserve file-based status but get runtime details
	assert.Equal(t, "running-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusRunning, workload.Status)   // From file
	assert.Equal(t, "container started", workload.StatusContext) // From file
	assert.Equal(t, "test-image:latest", workload.Package)       // From runtime
	assert.Equal(t, 8080, workload.Port)                         // From runtime
	assert.Contains(t, workload.Labels, "custom-label")          // From runtime
}

func TestFileStatusManager_SetWorkloadStatus(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Update the status
	err = manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Note: Cannot verify status was updated via GetWorkload since current implementation returns empty Workload
	// Instead verify by reading the file directly

	// Verify the file on disk
	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
	assert.Equal(t, "container started", statusFileData.StatusContext)
	// CreatedAt should be preserved, UpdatedAt should be newer
	assert.False(t, statusFileData.CreatedAt.IsZero())
	assert.False(t, statusFileData.UpdatedAt.IsZero())
	assert.True(t, statusFileData.UpdatedAt.After(statusFileData.CreatedAt) ||
		statusFileData.UpdatedAt.Equal(statusFileData.CreatedAt))
}

func TestFileStatusManager_SetWorkloadStatusSlashes(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	workloadName := testWorkloadWithSlash

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Update the status
	manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRunning, "container started")

	// Note: Cannot verify status was updated via GetWorkload since current implementation returns empty Workload
	// Instead verify by reading the file directly

	// Verify the file on disk
	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
	assert.Equal(t, "container started", statusFileData.StatusContext)
	// CreatedAt should be preserved, UpdatedAt should be newer
	assert.False(t, statusFileData.CreatedAt.IsZero())
	assert.False(t, statusFileData.UpdatedAt.IsZero())
	assert.True(t, statusFileData.UpdatedAt.After(statusFileData.CreatedAt) ||
		statusFileData.UpdatedAt.Equal(statusFileData.CreatedAt))
}

func TestFileStatusManager_SetWorkloadStatus_NotFound(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Try to set status for non-existent workload - creates file since no runtime check
	err := manager.SetWorkloadStatus(ctx, "non-existent", rt.WorkloadStatusRunning, "test")
	require.NoError(t, err)

	// Verify file was created (current behavior creates files regardless)
	statusFile := filepath.Join(tempDir, "non-existent.json")
	assert.FileExists(t, statusFile)

	// Verify file contents
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
	assert.Equal(t, "test", statusFileData.StatusContext)
	assert.False(t, statusFileData.CreatedAt.IsZero())
	assert.False(t, statusFileData.UpdatedAt.IsZero())
}

func TestFileStatusManager_SetWorkloadStatus_PreservesPID(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// First, create a workload with status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "initializing")
	require.NoError(t, err)

	// Then set the PID
	err = manager.SetWorkloadPID(ctx, "test-workload", 12345)
	require.NoError(t, err)

	// Read the file to verify initial state
	statusFile := filepath.Join(tempDir, "test-workload.json")
	originalData, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var originalStatusFile workloadStatusFile
	err = json.Unmarshal(originalData, &originalStatusFile)
	require.NoError(t, err)

	// Verify initial state
	assert.Equal(t, rt.WorkloadStatusStarting, originalStatusFile.Status)
	assert.Equal(t, "initializing", originalStatusFile.StatusContext)
	assert.Equal(t, 12345, originalStatusFile.ProcessID)

	// Wait a bit to ensure timestamps are different
	time.Sleep(10 * time.Millisecond)

	// Now update ONLY the status using SetWorkloadStatus (should preserve PID)
	err = manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "container ready")
	require.NoError(t, err)

	// Read the file again to verify PID was preserved
	updatedData, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var updatedStatusFile workloadStatusFile
	err = json.Unmarshal(updatedData, &updatedStatusFile)
	require.NoError(t, err)

	// Verify that status and context were updated but PID was preserved
	assert.Equal(t, rt.WorkloadStatusRunning, updatedStatusFile.Status)        // Status updated
	assert.Equal(t, "container ready", updatedStatusFile.StatusContext)        // Context updated
	assert.Equal(t, 12345, updatedStatusFile.ProcessID)                        // PID preserved
	assert.Equal(t, originalStatusFile.CreatedAt, updatedStatusFile.CreatedAt) // CreatedAt preserved
	assert.True(t, updatedStatusFile.UpdatedAt.After(originalStatusFile.UpdatedAt) ||
		updatedStatusFile.UpdatedAt.Equal(originalStatusFile.UpdatedAt)) // UpdatedAt updated
}

func TestFileStatusManager_DeleteWorkloadStatus(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.FileExists(t, statusFile)

	// Delete the status
	err = manager.DeleteWorkloadStatus(ctx, "test-workload")
	require.NoError(t, err)

	// Verify file was deleted
	assert.NoFileExists(t, statusFile)
}

func TestFileStatusManager_DeleteWorkloadStatus_NotFound(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Try to delete non-existent workload - should not error
	err := manager.DeleteWorkloadStatus(ctx, "non-existent")
	assert.NoError(t, err)
}

func TestFileStatusManager_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	tempDir := t.TempDir()
	mockRuntime := rtmocks.NewMockRuntime(ctrl)
	mockRunConfigStore := stateMocks.NewMockStore(ctrl)
	manager := &fileStatusManager{
		baseDir:        tempDir,
		runtime:        mockRuntime,
		runConfigStore: mockRunConfigStore,
	}
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil).AnyTimes()

	// Create a new mock reader for each call to avoid race conditions
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "test-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "test-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a workload status
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Test concurrent reads - should not conflict
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func() {
			defer func() { done <- true }()
			workload, err := manager.GetWorkload(ctx, "test-workload")
			assert.NoError(t, err)
			assert.Equal(t, "test-workload", workload.Name)
			assert.Equal(t, rt.WorkloadStatusStarting, workload.Status)
		}()
	}

	// Wait for all reads to complete
	for i := 0; i < 10; i++ {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for concurrent reads")
		}
	}
}

func TestFileStatusManager_ValidateRunningWorkload_Remote(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	tempDir := t.TempDir()
	mockRuntime := rtmocks.NewMockRuntime(ctrl)
	manager := &fileStatusManager{
		baseDir: tempDir,
		runtime: mockRuntime,
	}
	ctx := context.Background()

	// Create a remote workload with running status
	remoteWorkload := core.Workload{
		Name:          "remote-test",
		Status:        rt.WorkloadStatusRunning,
		Remote:        true,
		StatusContext: "remote server",
		CreatedAt:     time.Now(),
	}

	// Mock runtime should NOT be called for remote workloads
	// (no expectations set, so any call would fail the test)

	// Validate the remote workload (PID is irrelevant for remote workloads)
	result, err := manager.validateRunningWorkload(ctx, "remote-test", remoteWorkload, 0)
	require.NoError(t, err)

	// Should return the workload unchanged without calling runtime
	assert.Equal(t, remoteWorkload.Name, result.Name)
	assert.Equal(t, remoteWorkload.Status, result.Status)
	assert.Equal(t, remoteWorkload.Remote, result.Remote)
	assert.Equal(t, remoteWorkload.StatusContext, result.StatusContext)
}

func TestFileStatusManager_FullLifecycle(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	tempDir := t.TempDir()
	mockRuntime := rtmocks.NewMockRuntime(ctrl)
	manager := &fileStatusManager{
		baseDir: tempDir,
		runtime: mockRuntime,
	}
	ctx := context.Background()

	workloadName := "lifecycle-test"

	// 1. Create workload
	err := manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// 2. Update to running
	manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRunning, "started successfully")

	// 3. Update to stopping
	manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStopping, "shutdown initiated")

	// 4. Update to stopped
	manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStopped, "shutdown complete")

	// 5. Delete workload
	err = manager.DeleteWorkloadStatus(ctx, workloadName)
	require.NoError(t, err)

	// Mock runtime to return error for deleted workload (now falls back to runtime)
	mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(rt.ContainerInfo{}, errors.New("workload not found in runtime"))

	// Verify GetWorkload properly returns an error for deleted workload
	_, err = manager.GetWorkload(ctx, workloadName)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "workload not found in runtime")
}

func TestFileStatusManager_ListWorkloads(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		setup            func(*fileStatusManager) error
		listAll          bool
		labelFilters     []string
		setupRuntimeMock func(*rtmocks.MockRuntime)
		expectedCount    int
		expectedError    string
		checkWorkloads   func([]core.Workload)
	}{
		{
			name:    "empty directory",
			setup:   func(_ *fileStatusManager) error { return nil },
			listAll: true,
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				// Runtime is always called, even for empty directory
				m.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)
			},
			expectedCount: 0,
		},
		{
			name: "single starting workload",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				return f.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
			},
			listAll: true,
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				// Runtime is always called - return empty for file-only workload
				m.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)
			},
			expectedCount: 1,
			checkWorkloads: func(workloads []core.Workload) {
				assert.Equal(t, "test-workload", workloads[0].Name)
				assert.Equal(t, rt.WorkloadStatusStarting, workloads[0].Status)
			},
		},
		{
			name: "mixed workload statuses with listAll=false",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				// Create a starting workload
				if err := f.SetWorkloadStatus(ctx, "starting-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				// Create a running workload
				if err := f.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				f.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusRunning, "container started")
				return nil
			},
			listAll: false, // Only running workloads
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				// Mock runtime call for running workload
				info := rt.ContainerInfo{
					Name:   "running-workload",
					Image:  "test-image:latest",
					Status: "running",
					State:  rt.WorkloadStatusRunning,
					Labels: map[string]string{
						"toolhive":           "true",
						"toolhive-name":      "running-workload",
						"toolhive-transport": "sse",
						"toolhive-port":      "8080",
						"toolhive-tool-type": "mcp",
					},
				}
				m.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{info}, nil)
			},
			expectedCount: 1,
			checkWorkloads: func(workloads []core.Workload) {
				assert.Equal(t, "running-workload", workloads[0].Name)
				assert.Equal(t, rt.WorkloadStatusRunning, workloads[0].Status)
			},
		},
		{
			name: "mixed workload statuses with listAll=true",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				// Create a starting workload
				if err := f.SetWorkloadStatus(ctx, "starting-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				// Create a running workload
				if err := f.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				f.SetWorkloadStatus(ctx, "running-workload", rt.WorkloadStatusRunning, "container started")
				return nil
			},
			listAll: true, // All workloads
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				// Mock runtime call for running workload
				info := rt.ContainerInfo{
					Name:   "running-workload",
					Image:  "test-image:latest",
					Status: "running",
					State:  rt.WorkloadStatusRunning,
					Labels: map[string]string{
						"toolhive":           "true",
						"toolhive-name":      "running-workload",
						"toolhive-transport": "sse",
						"toolhive-port":      "8080",
						"toolhive-tool-type": "mcp",
					},
				}
				m.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{info}, nil)
			},
			expectedCount: 2,
		},
		{
			name: "auth_retrying workload is visible with listAll=false",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				// fileStatusManager.ListWorkloads handles non-remote workloads
				// (remote workloads are dropped before filtering and listed in
				// pkg/workloads/lister). In this container-side filter,
				// AuthRetrying is surfaced alongside Running while other
				// non-Running statuses (Unhealthy, Unauthenticated, etc.)
				// remain hidden.
				if err := f.SetWorkloadStatus(ctx, "retrying-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				if err := f.SetWorkloadStatus(ctx, "retrying-workload", rt.WorkloadStatusAuthRetrying, "transient refresh failing"); err != nil {
					return err
				}
				// Also seed an Unauthenticated workload to confirm it stays hidden.
				if err := f.SetWorkloadStatus(ctx, "dead-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				return f.SetWorkloadStatus(ctx, "dead-workload", rt.WorkloadStatusUnauthenticated, "permanent failure")
			},
			listAll: false,
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				m.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)
			},
			expectedCount: 1,
			checkWorkloads: func(workloads []core.Workload) {
				assert.Equal(t, "retrying-workload", workloads[0].Name)
				assert.Equal(t, rt.WorkloadStatusAuthRetrying, workloads[0].Status)
			},
		},
		{
			name: "invalid label filter",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				return f.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
			},
			listAll:      true,
			labelFilters: []string{"invalid-filter"},
			setupRuntimeMock: func(_ *rtmocks.MockRuntime) {
				// Runtime is not called due to early filter parsing error
			},
			expectedError: "failed to parse label filters",
		},
		{
			name: "merge runtime and file workloads",
			setup: func(f *fileStatusManager) error {
				ctx := context.Background()
				// Create file workload that will merge with runtime
				if err := f.SetWorkloadStatus(ctx, "merge-workload", rt.WorkloadStatusStarting, ""); err != nil {
					return err
				}
				f.SetWorkloadStatus(ctx, "merge-workload", rt.WorkloadStatusStopping, "shutting down")
				return nil
			},
			listAll: true,
			setupRuntimeMock: func(m *rtmocks.MockRuntime) {
				containers := []rt.ContainerInfo{
					{
						Name:   "merge-workload",
						Image:  "runtime-image:latest",
						Status: "Up 1 hour",
						State:  rt.WorkloadStatusRunning, // Runtime says running
						Labels: map[string]string{
							"toolhive":           "true",
							"toolhive-name":      "merge-workload",
							"toolhive-transport": "http",
							"toolhive-port":      "9090",
							"toolhive-tool-type": "mcp",
							"runtime-label":      "runtime-value",
						},
					},
					{
						Name:   "runtime-only-workload",
						Image:  "runtime-only:latest",
						Status: "Up 30 minutes",
						State:  rt.WorkloadStatusRunning,
						Labels: map[string]string{
							"toolhive":           "true",
							"toolhive-name":      "runtime-only-workload",
							"toolhive-transport": "sse",
							"toolhive-port":      "8080",
							"toolhive-tool-type": "mcp",
						},
					},
				}
				m.EXPECT().ListWorkloads(gomock.Any()).Return(containers, nil)
			},
			expectedCount: 2,
			checkWorkloads: func(workloads []core.Workload) {
				// Find the merged workload
				var mergedWorkload *core.Workload
				var runtimeOnlyWorkload *core.Workload
				for i := range workloads {
					switch workloads[i].Name {
					case "merge-workload":
						mergedWorkload = &workloads[i]
					case "runtime-only-workload":
						runtimeOnlyWorkload = &workloads[i]
					}
				}

				require.NotNil(t, mergedWorkload, "merged workload should exist")
				require.NotNil(t, runtimeOnlyWorkload, "runtime-only workload should exist")

				// Merged workload should prefer file status but have runtime details
				assert.Equal(t, "merge-workload", mergedWorkload.Name)
				assert.Equal(t, rt.WorkloadStatusStopping, mergedWorkload.Status) // From file
				assert.Equal(t, "shutting down", mergedWorkload.StatusContext)    // From file
				assert.Equal(t, "runtime-image:latest", mergedWorkload.Package)   // From runtime
				assert.Equal(t, 9090, mergedWorkload.Port)                        // From runtime
				assert.Contains(t, mergedWorkload.Labels, "runtime-label")        // From runtime

				// Runtime-only workload should be normal
				assert.Equal(t, "runtime-only-workload", runtimeOnlyWorkload.Name)
				assert.Equal(t, rt.WorkloadStatusRunning, runtimeOnlyWorkload.Status)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
			tt.setupRuntimeMock(mockRuntime)

			// Mock the run config store Exists for isRemoteWorkload check
			mockRunConfigStore.EXPECT().Exists(gomock.Any(), gomock.Any()).Return(true, nil).AnyTimes()

			// Create a flexible mock reader that returns non-remote configuration data for any workload
			mockRunConfigStore.EXPECT().GetReader(gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, name string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(fmt.Sprintf(`{"name": "%s", "transport": "sse"}`, name))), nil
				}).AnyTimes()

			// Setup test data
			err := tt.setup(manager)
			require.NoError(t, err)

			ctx := context.Background()
			workloads, err := manager.ListWorkloads(ctx, tt.listAll, tt.labelFilters)

			if tt.expectedError != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedError)
				assert.Nil(t, workloads)
			} else {
				assert.NoError(t, err)
				assert.Len(t, workloads, tt.expectedCount)
				if tt.checkWorkloads != nil {
					tt.checkWorkloads(workloads)
				}
			}
		})
	}
}

func TestFileStatusManager_GetWorkload_UnhealthyDetection(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "test-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "test-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// First, set the workload status to running in the file
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Mock the runtime to return a stopped workload (mismatch with file)
	stoppedInfo := rt.ContainerInfo{
		Name:    "test-workload",
		Image:   "test-image:latest",
		Status:  "Exited (0) 2 minutes ago",
		State:   rt.WorkloadStatusStopped, // Runtime says stopped
		Created: time.Now().Add(-10 * time.Minute),
		Labels: map[string]string{
			"toolhive":      "true",
			"toolhive-name": "test-workload",
		},
	}

	mockRuntime.EXPECT().
		GetWorkloadInfo(gomock.Any(), "test-workload").
		Return(stoppedInfo, nil)

	// Mock the call to SetWorkloadStatus that will be made to update to unhealthy
	// This is tricky because we need to intercept the call but allow it to proceed
	// For simplicity, we'll just allow the call to succeed
	mockRuntime.EXPECT().
		GetWorkloadInfo(gomock.Any(), "test-workload").
		Return(stoppedInfo, nil).
		AnyTimes() // Allow multiple calls during the SetWorkloadStatus operation

	// Get the workload - this should detect the mismatch and return unhealthy status
	workload, err := manager.GetWorkload(ctx, "test-workload")
	require.NoError(t, err)

	// Verify the workload is marked as unhealthy
	assert.Equal(t, "test-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusUnhealthy, workload.Status)
	assert.Contains(t, workload.StatusContext, "workload status mismatch")
	assert.Contains(t, workload.StatusContext, "file indicates running")
	assert.Contains(t, workload.StatusContext, "runtime shows stopped")
	assert.Equal(t, "test-image:latest", workload.Package)

	// Verify the file was updated to unhealthy status
	// Get the workload again (this time without runtime mismatch since status is now unhealthy)
	statusFilePath := filepath.Join(manager.baseDir, "test-workload.json")
	data, err := os.ReadFile(statusFilePath)
	require.NoError(t, err)

	var statusFile workloadStatusFile
	err = json.Unmarshal(data, &statusFile)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusUnhealthy, statusFile.Status)
	assert.Contains(t, statusFile.StatusContext, "workload status mismatch")
}

func TestFileStatusManager_GetWorkload_HealthyRunningWorkload(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "healthy-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "healthy-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "healthy-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Set the workload status to running in the file
	err := manager.SetWorkloadStatus(ctx, "healthy-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Mock the runtime to return a running workload (matches file)
	runningInfo := rt.ContainerInfo{
		Name:    "healthy-workload",
		Image:   "test-image:latest",
		Status:  "Up 5 minutes",
		State:   rt.WorkloadStatusRunning, // Runtime says running (matches file)
		Created: time.Now().Add(-10 * time.Minute),
		Labels: map[string]string{
			"toolhive":      "true",
			"toolhive-name": "healthy-workload",
		},
	}

	mockRuntime.EXPECT().
		GetWorkloadInfo(gomock.Any(), "healthy-workload").
		Return(runningInfo, nil)

	// Get the workload - this should remain running since file and runtime match
	workload, err := manager.GetWorkload(ctx, "healthy-workload")
	require.NoError(t, err)

	// Verify the workload remains running
	assert.Equal(t, "healthy-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusRunning, workload.Status)
	assert.Equal(t, "container started", workload.StatusContext) // Original file context preserved
	assert.Equal(t, "test-image:latest", workload.Package)
}

func TestFileStatusManager_GetWorkload_ProxyNotRunning(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "proxy-down-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "proxy-down-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "proxy-down-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// First, create a status file manually to ensure file is found
	statusFile := workloadStatusFile{
		Status:        rt.WorkloadStatusRunning,
		StatusContext: "container started",
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	statusFilePath := filepath.Join(manager.baseDir, "proxy-down-workload.json")
	statusData, err := json.Marshal(statusFile)
	require.NoError(t, err)
	err = os.WriteFile(statusFilePath, statusData, 0644)
	require.NoError(t, err)

	// Mock the runtime to return a running workload with proper labels
	runningInfo := rt.ContainerInfo{
		Name:    "proxy-down-workload",
		Image:   "test-image:latest",
		Status:  "Up 5 minutes",
		State:   rt.WorkloadStatusRunning, // Runtime says running (matches file)
		Created: time.Now().Add(-10 * time.Minute),
		Labels: map[string]string{
			"toolhive":          "true",
			"toolhive-name":     "proxy-down-workload",
			"toolhive-basename": "proxy-down-workload", // This is the base name for proxy
		},
	}

	// Mock the GetWorkloadInfo call that will be made during the proxy check
	mockRuntime.EXPECT().
		GetWorkloadInfo(gomock.Any(), "proxy-down-workload").
		Return(runningInfo, nil).
		AnyTimes() // Allow multiple calls during the SetWorkloadStatus operation as well

	// Note: proxy.IsRunning will check the actual system, but since there's no proxy
	// process running for "proxy-down-workload", it will return false

	// Get the workload - this should detect the proxy is not running and return unhealthy
	workload, err := manager.GetWorkload(ctx, "proxy-down-workload")
	require.NoError(t, err)

	// Verify the workload is marked as unhealthy due to proxy not running
	assert.Equal(t, "proxy-down-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusUnhealthy, workload.Status)
	assert.Contains(t, workload.StatusContext, "proxy process not running")
	assert.Contains(t, workload.StatusContext, "proxy-down-workload")
	assert.Contains(t, workload.StatusContext, "not active")
	assert.Equal(t, "test-image:latest", workload.Package)

	// Verify the file was updated to unhealthy status
	data, err := os.ReadFile(statusFilePath)
	require.NoError(t, err)

	var updatedStatusFile workloadStatusFile
	err = json.Unmarshal(data, &updatedStatusFile)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusUnhealthy, updatedStatusFile.Status)
	assert.Contains(t, updatedStatusFile.StatusContext, "proxy process not running")
}

func TestFileStatusManager_GetWorkload_HealthyWithProxy(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "healthy-with-proxy").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "healthy-with-proxy").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "healthy-with-proxy", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Set the workload status to running in the file
	err := manager.SetWorkloadStatus(ctx, "healthy-with-proxy", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Mock the runtime to return a running workload without base name (no proxy check)
	runningInfo := rt.ContainerInfo{
		Name:    "healthy-with-proxy",
		Image:   "test-image:latest",
		Status:  "Up 5 minutes",
		State:   rt.WorkloadStatusRunning,
		Created: time.Now().Add(-10 * time.Minute),
		Labels: map[string]string{
			"toolhive":      "true",
			"toolhive-name": "healthy-with-proxy",
			// No toolhive-base-name label, so proxy check will be skipped
		},
	}

	mockRuntime.EXPECT().
		GetWorkloadInfo(gomock.Any(), "healthy-with-proxy").
		Return(runningInfo, nil)

	// Get the workload - this should remain running since there's no base name for proxy check
	workload, err := manager.GetWorkload(ctx, "healthy-with-proxy")
	require.NoError(t, err)

	// Verify the workload remains running (no proxy check due to missing base name)
	assert.Equal(t, "healthy-with-proxy", workload.Name)
	assert.Equal(t, rt.WorkloadStatusRunning, workload.Status)
	assert.Equal(t, "container started", workload.StatusContext) // Original file context preserved
	assert.Equal(t, "test-image:latest", workload.Package)
}

func TestFileStatusManager_ListWorkloads_WithValidation(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), gomock.Any()).Return(true, nil).AnyTimes()

	// Create mock readers that return non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, name string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(fmt.Sprintf(`{"name": "%s", "transport": "sse"}`, name))), nil
	}).AnyTimes()

	// Create file workloads - one healthy running, one with runtime mismatch, one with proxy down
	err := manager.SetWorkloadStatus(ctx, "healthy-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	err = manager.SetWorkloadStatus(ctx, "runtime-mismatch", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	err = manager.SetWorkloadStatus(ctx, "proxy-down", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	// Mock runtime containers
	runtimeContainers := []rt.ContainerInfo{
		{
			Name:   "healthy-workload",
			Image:  "healthy:latest",
			Status: "Up 5 minutes",
			State:  rt.WorkloadStatusRunning,
			Labels: map[string]string{
				"toolhive":      "true",
				"toolhive-name": "healthy-workload",
			},
		},
		{
			Name:   "runtime-mismatch",
			Image:  "mismatch:latest",
			Status: "Exited (0) 1 minute ago",
			State:  rt.WorkloadStatusStopped, // Runtime says stopped, file says running
			Labels: map[string]string{
				"toolhive":      "true",
				"toolhive-name": "runtime-mismatch",
			},
		},
		{
			Name:   "proxy-down",
			Image:  "proxy:latest",
			Status: "Up 3 minutes",
			State:  rt.WorkloadStatusRunning,
			Labels: map[string]string{
				"toolhive":          "true",
				"toolhive-name":     "proxy-down",
				"toolhive-basename": "proxy-down", // This will trigger proxy check
			},
		},
	}

	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return(runtimeContainers, nil)

	// List all workloads
	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)

	// Should have 3 workloads
	require.Len(t, workloads, 3)

	// Create a map for easier assertion
	workloadMap := make(map[string]core.Workload)
	for _, w := range workloads {
		workloadMap[w.Name] = w
	}

	// Verify healthy workload remains running
	healthyWorkload, exists := workloadMap["healthy-workload"]
	require.True(t, exists)
	assert.Equal(t, rt.WorkloadStatusRunning, healthyWorkload.Status)

	// Verify runtime mismatch workload is marked unhealthy (status might be updated async)
	// We'll check for either unhealthy or the original status with mismatch context
	runtimeMismatch, exists := workloadMap["runtime-mismatch"]
	require.True(t, exists)
	// The workload should either be marked unhealthy or have a status context indicating the issue
	isValidatedUnhealthy := runtimeMismatch.Status == rt.WorkloadStatusUnhealthy ||
		strings.Contains(runtimeMismatch.StatusContext, "mismatch")
	assert.True(t, isValidatedUnhealthy, "Runtime mismatch workload should be detected as unhealthy")

	// Verify proxy down workload is detected (proxy.IsRunning will return false for non-existent proxy)
	proxyDown, exists := workloadMap["proxy-down"]
	require.True(t, exists)
	// Similar check - should be unhealthy or have proxy-related context
	isProxyValidated := proxyDown.Status == rt.WorkloadStatusUnhealthy ||
		strings.Contains(proxyDown.StatusContext, "proxy")
	assert.True(t, isProxyValidated, "Proxy down workload should be detected as unhealthy")
}

// TestFileStatusManager_ListWorkloads_DoesNotPoisonWorkloadStartingDuringList
// pins the snapshot ordering inside ListWorkloads: status files must be read
// before the runtime is queried. With the inverted order, a workload whose
// status file flips starting → running between the two snapshots (a `thv run`
// finishing concurrently) is seen as "file running, runtime missing", and
// handleRuntimeMissing permanently overwrites its status file as unhealthy —
// poisoning a healthy, freshly started workload. The mock flips the file to
// running from inside the runtime-list call, which under the correct ordering
// is the later of the two snapshots.
func TestFileStatusManager_ListWorkloads_DoesNotPoisonWorkloadStartingDuringList(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	mockRunConfigStore.EXPECT().Exists(gomock.Any(), gomock.Any()).Return(false, nil).AnyTimes()

	const workloadName = "starting-workload"
	require.NoError(t, manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStarting, "container starting"))

	// Simulate the concurrent startup completing between the file snapshot and
	// the runtime snapshot: flip the file to running and return a runtime view
	// from before the container existed.
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).DoAndReturn(func(callCtx context.Context) ([]rt.ContainerInfo, error) {
		require.NoError(t, manager.SetWorkloadStatus(callCtx, workloadName, rt.WorkloadStatusRunning, ""))
		return []rt.ContainerInfo{}, nil
	})

	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	assert.Equal(t, workloadName, workloads[0].Name)
	assert.Equal(t, rt.WorkloadStatusStarting, workloads[0].Status,
		"a workload still starting in the file snapshot must be reported as starting, not poisoned")

	// The persisted status file must still say running: ListWorkloads must not
	// have overwritten the concurrent writer's state with unhealthy.
	data, err := os.ReadFile(manager.getStatusFilePath(workloadName))
	require.NoError(t, err)
	var persisted workloadStatusFile
	require.NoError(t, json.Unmarshal(data, &persisted))
	assert.Equal(t, rt.WorkloadStatusRunning, persisted.Status,
		"ListWorkloads must not overwrite the status file of a workload that finished starting mid-list")
}

// TestFileStatusManager_ListWorkloads_UnhealthyMarkIsGuarded pins the guarded
// write in handleRuntimeMissing: by the time the merge decides to mark a
// workload unhealthy, its snapshot is stale, and a concurrent `thv rm` may
// have deleted the status file (an unconditional SetWorkloadStatus would
// recreate it as a ghost) or moved it to `removing` (which must not be
// clobbered by a stale unhealthy verdict). Both mutations are injected from
// inside the runtime-list call, which is the later snapshot.
func TestFileStatusManager_ListWorkloads_UnhealthyMarkIsGuarded(t *testing.T) {
	t.Parallel()

	const workloadName = "guarded-workload"

	tests := []struct {
		name            string
		mutate          func(ctx context.Context, m *fileStatusManager)
		wantFileExists  bool
		wantFileStatus  rt.WorkloadStatus
		wantFileContext string
	}{
		{
			name: "file deleted mid-list is not resurrected",
			mutate: func(ctx context.Context, m *fileStatusManager) {
				require.NoError(t, m.DeleteWorkloadStatus(ctx, workloadName))
			},
			wantFileExists: false,
		},
		{
			name: "status moved to removing mid-list is not clobbered",
			mutate: func(ctx context.Context, m *fileStatusManager) {
				require.NoError(t, m.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRemoving, "being removed"))
			},
			wantFileExists:  true,
			wantFileStatus:  rt.WorkloadStatusRemoving,
			wantFileContext: "being removed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
			ctx := context.Background()

			mockRunConfigStore.EXPECT().Exists(gomock.Any(), gomock.Any()).Return(false, nil).AnyTimes()

			require.NoError(t, manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRunning, "container started"))

			mockRuntime.EXPECT().ListWorkloads(gomock.Any()).DoAndReturn(func(callCtx context.Context) ([]rt.ContainerInfo, error) {
				tt.mutate(callCtx, manager)
				return []rt.ContainerInfo{}, nil
			})

			_, err := manager.ListWorkloads(ctx, true, nil)
			require.NoError(t, err)

			data, err := os.ReadFile(manager.getStatusFilePath(workloadName))
			if !tt.wantFileExists {
				require.True(t, os.IsNotExist(err),
					"status file deleted by a concurrent rm must not be recreated by ListWorkloads")
				return
			}
			require.NoError(t, err)
			var persisted workloadStatusFile
			require.NoError(t, json.Unmarshal(data, &persisted))
			assert.Equal(t, tt.wantFileStatus, persisted.Status,
				"a status written after the merge's observation must not be clobbered")
			assert.Equal(t, tt.wantFileContext, persisted.StatusContext)
		})
	}
}

func TestFileStatusManager_GetWorkload_vs_ListWorkloads_Consistency(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "test-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "test-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a workload status file
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Mock runtime to return empty (workload exists only in file)
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	// GetWorkload for a starting workload doesn't call runtime (only running workloads are validated)
	workload, err := manager.GetWorkload(ctx, "test-workload")
	require.NoError(t, err)
	assert.Equal(t, "test-workload", workload.Name)
	assert.Equal(t, rt.WorkloadStatusStarting, workload.Status)

	// ListWorkloads should include the same file-based workload
	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)

	// Should find the file-based workload in the list
	require.Len(t, workloads, 1)
	assert.Equal(t, "test-workload", workloads[0].Name)
	assert.Equal(t, rt.WorkloadStatusStarting, workloads[0].Status)

	// Both operations should return the same workload data for consistency
	assert.Equal(t, workload.Name, workloads[0].Name)
	assert.Equal(t, workload.Status, workloads[0].Status)
	assert.Equal(t, workload.StatusContext, workloads[0].StatusContext)
}

func TestFileStatusManager_ListWorkloads_CorruptedFile(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock the run config store Exists for isRemoteWorkload check
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "good-workload").Return(true, nil).AnyTimes()

	// Create a mock reader that returns non-remote configuration data (fresh reader each call)
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "good-workload").DoAndReturn(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"name": "good-workload", "transport": "sse"}`)), nil
	}).AnyTimes()

	// Create a valid workload first
	err := manager.SetWorkloadStatus(ctx, "good-workload", rt.WorkloadStatusStarting, "")
	require.NoError(t, err)

	// Create a corrupted status file manually
	corruptedFile := filepath.Join(manager.baseDir, "corrupted-workload.json")
	err = os.WriteFile(corruptedFile, []byte(`{"invalid": json content`), 0644)
	require.NoError(t, err)

	// Create an empty status file
	emptyFile := filepath.Join(manager.baseDir, "empty-workload.json")
	err = os.WriteFile(emptyFile, []byte(``), 0644)
	require.NoError(t, err)

	// Mock runtime to return empty
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	// ListWorkloads should handle corrupted files gracefully
	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)

	// Should only return the good workload, corrupted ones should be skipped with warnings
	require.Len(t, workloads, 1)
	assert.Equal(t, "good-workload", workloads[0].Name)
}

func TestFileStatusManager_ListWorkloads_MissingRequiredFields(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	tempDir := t.TempDir()
	mockRuntime := rtmocks.NewMockRuntime(ctrl)
	manager := &fileStatusManager{
		baseDir: tempDir,
		runtime: mockRuntime,
	}
	ctx := context.Background()

	// Create a status file missing required fields
	invalidStatusFile := workloadStatusFile{
		// Missing Status field
		StatusContext: "some context",
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	statusFilePath := filepath.Join(tempDir, "invalid-fields.json")
	data, err := json.MarshalIndent(invalidStatusFile, "", "  ")
	require.NoError(t, err)
	err = os.WriteFile(statusFilePath, data, 0644)
	require.NoError(t, err)

	// Create a status file missing created_at
	invalidStatusFile2 := workloadStatusFile{
		Status:        rt.WorkloadStatusRunning,
		StatusContext: "some context",
		// Missing CreatedAt field (will be zero value)
		UpdatedAt: time.Now(),
	}
	statusFilePath2 := filepath.Join(tempDir, "missing-created.json")
	data2, err := json.MarshalIndent(invalidStatusFile2, "", "  ")
	require.NoError(t, err)
	err = os.WriteFile(statusFilePath2, data2, 0644)
	require.NoError(t, err)

	// Mock runtime to return empty
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	// ListWorkloads should handle files with missing required fields gracefully
	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)

	// Should return empty since both files are invalid
	assert.Len(t, workloads, 0)
}

func TestFileStatusManager_ReadStatusFile_Validation(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}

	tests := []struct {
		name        string
		fileContent string
		expectError string
	}{
		{
			name:        "empty file",
			fileContent: "",
			expectError: "status file is empty",
		},
		{
			name:        "invalid json",
			fileContent: `{"invalid": json}`,
			expectError: "failed to parse status file", // Recovery will be attempted but will fail
		},
		{
			name:        "missing status field",
			fileContent: `{"status_context": "test", "created_at": "2023-01-01T00:00:00Z", "updated_at": "2023-01-01T00:00:00Z"}`,
			expectError: "status file missing required 'status' field",
		},
		{
			name:        "missing created_at field",
			fileContent: `{"status": "running", "status_context": "test", "updated_at": "2023-01-01T00:00:00Z"}`,
			expectError: "status file missing or invalid 'created_at' field",
		},
		{
			name:        "valid file",
			fileContent: `{"status": "running", "status_context": "test", "created_at": "2023-01-01T00:00:00Z", "updated_at": "2023-01-01T00:00:00Z"}`,
			expectError: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Create test file
			testFile := filepath.Join(tempDir, tt.name+".json")
			err := os.WriteFile(testFile, []byte(tt.fileContent), 0644)
			require.NoError(t, err)

			// Test readStatusFile
			statusFile, err := manager.readStatusFile(testFile)

			if tt.expectError != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectError)
				assert.Nil(t, statusFile)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, statusFile)
				assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)
			}

			// Clean up
			os.Remove(testFile)
		})
	}
}

func TestFileStatusManager_SetWorkloadPID_NonExistentWorkload(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Test setting PID for non-existent workload (should be a noop)
	err := manager.SetWorkloadPID(ctx, "test-workload", 12345)
	require.NoError(t, err)

	// Verify no file was created (since it's a noop)
	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.NoFileExists(t, statusFile)
}

func TestFileStatusManager_SetWorkloadPID_Update(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create workload with initial status first
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "initializing")
	require.NoError(t, err)

	// Read the file to get the original timestamps
	statusFile := filepath.Join(tempDir, "test-workload.json")
	originalData, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var originalStatusFile workloadStatusFile
	err = json.Unmarshal(originalData, &originalStatusFile)
	require.NoError(t, err)

	// Set the PID on existing workload
	err = manager.SetWorkloadPID(ctx, "test-workload", 67890)
	require.NoError(t, err)

	// Verify file was updated
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	// Verify only PID was updated while preserving other fields
	assert.Equal(t, rt.WorkloadStatusStarting, statusFileData.Status)       // Status preserved
	assert.Equal(t, "initializing", statusFileData.StatusContext)           // Context preserved
	assert.Equal(t, 67890, statusFileData.ProcessID)                        // PID updated
	assert.Equal(t, originalStatusFile.CreatedAt, statusFileData.CreatedAt) // CreatedAt preserved
	assert.True(t, statusFileData.UpdatedAt.After(originalStatusFile.UpdatedAt) ||
		statusFileData.UpdatedAt.Equal(originalStatusFile.UpdatedAt)) // UpdatedAt updated
}

func TestFileStatusManager_SetWorkloadPID_WithSlashes(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	workloadName := testWorkloadWithSlash

	// First create the workload
	err := manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRunning, "started")
	require.NoError(t, err)

	// Then set the PID for workload name with slashes
	err = manager.SetWorkloadPID(ctx, workloadName, 11111)
	require.NoError(t, err)

	// Verify file was created with slashes replaced by dashes
	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.FileExists(t, statusFile)

	// Verify file contents
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
	assert.Equal(t, "started", statusFileData.StatusContext)
	assert.Equal(t, 11111, statusFileData.ProcessID)
}

func TestFileStatusManager_SetWorkloadPID_ZeroPID(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// First create the workload
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStopped, "container stopped")
	require.NoError(t, err)

	// Test setting PID 0 (which is valid - means no process)
	err = manager.SetWorkloadPID(ctx, "test-workload", 0)
	require.NoError(t, err)

	// Verify file was created with PID 0
	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusStopped, statusFileData.Status)
	assert.Equal(t, "container stopped", statusFileData.StatusContext)
	assert.Equal(t, 0, statusFileData.ProcessID)
}

func TestFileStatusManager_SetWorkloadPID_PreservesCreatedAt(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create workload first
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusStarting, "initializing")
	require.NoError(t, err)

	// Get the original created time
	statusFile := filepath.Join(tempDir, "test-workload.json")
	originalData, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var originalStatusFile workloadStatusFile
	err = json.Unmarshal(originalData, &originalStatusFile)
	require.NoError(t, err)
	originalCreatedAt := originalStatusFile.CreatedAt

	// Wait a bit to ensure timestamps would be different
	time.Sleep(10 * time.Millisecond)

	// Update using SetWorkloadPID
	err = manager.SetWorkloadPID(ctx, "test-workload", 54321)
	require.NoError(t, err)

	// Verify CreatedAt is preserved
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, originalCreatedAt, statusFileData.CreatedAt)
	assert.True(t, statusFileData.UpdatedAt.After(originalCreatedAt))
	assert.Equal(t, rt.WorkloadStatusStarting, statusFileData.Status) // Status should be preserved
	assert.Equal(t, "initializing", statusFileData.StatusContext)     // Context should be preserved
	assert.Equal(t, 54321, statusFileData.ProcessID)                  // PID should be updated
}

func TestFileStatusManager_SetWorkloadPID_ConcurrentAccess(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create initial workload
	err := manager.SetWorkloadStatus(ctx, "concurrent-test", rt.WorkloadStatusStarting, "initializing")
	require.NoError(t, err)

	// Wait a tiny bit to ensure the initial status file is fully written
	time.Sleep(10 * time.Millisecond)

	// Test concurrent PID updates with fewer goroutines to reduce contention
	done := make(chan error, 3)

	go func() {
		err := manager.SetWorkloadPID(ctx, "concurrent-test", 1001)
		done <- err
	}()

	go func() {
		err := manager.SetWorkloadPID(ctx, "concurrent-test", 1002)
		done <- err
	}()

	go func() {
		err := manager.SetWorkloadPID(ctx, "concurrent-test", 1003)
		done <- err
	}()

	// Wait for all updates to complete and check for errors
	for i := 0; i < 3; i++ {
		select {
		case err := <-done:
			assert.NoError(t, err, "SetWorkloadPID should not fail")
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for concurrent PID updates")
		}
	}

	// Verify file exists and is valid
	statusFile := filepath.Join(tempDir, "concurrent-test.json")
	require.FileExists(t, statusFile)

	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	// The status should remain unchanged (starting) since we only updated PIDs
	assert.Equal(t, rt.WorkloadStatusStarting, statusFileData.Status)
	assert.Equal(t, "initializing", statusFileData.StatusContext)

	// The final PID should be one of the three values we set concurrently
	validPIDs := []int{1001, 1002, 1003}
	assert.Contains(t, validPIDs, statusFileData.ProcessID, "PID should be one of the concurrently set values")
}

func TestFileStatusManager_ResetWorkloadPID_NonExistentWorkload(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Test resetting PID for non-existent workload (should be a noop)
	err := manager.ResetWorkloadPID(ctx, "test-workload")
	require.NoError(t, err)

	// Verify no file was created (since it's a noop)
	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.NoFileExists(t, statusFile)
}

func TestFileStatusManager_ResetWorkloadPID_ExistingWorkload(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// First create a workload with a non-zero PID
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "container started")
	require.NoError(t, err)

	err = manager.SetWorkloadPID(ctx, "test-workload", 12345)
	require.NoError(t, err)

	// Verify the PID is set to 12345
	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)
	assert.Equal(t, 12345, statusFileData.ProcessID)

	// Now reset the PID
	err = manager.ResetWorkloadPID(ctx, "test-workload")
	require.NoError(t, err)

	// Verify the PID is now 0 and other fields are preserved
	data, err = os.ReadFile(statusFile)
	require.NoError(t, err)

	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, 0, statusFileData.ProcessID)                       // PID should be reset to 0
	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)   // Status should be preserved
	assert.Equal(t, "container started", statusFileData.StatusContext) // Context should be preserved
}

func TestFileStatusManager_ResetWorkloadPID_WithSlashes(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	workloadName := testWorkloadWithSlash

	// First create the workload and set a PID
	err := manager.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusRunning, "started")
	require.NoError(t, err)

	err = manager.SetWorkloadPID(ctx, workloadName, 9999)
	require.NoError(t, err)

	// Reset the PID for workload name with slashes
	err = manager.ResetWorkloadPID(ctx, workloadName)
	require.NoError(t, err)

	// Verify file exists with slashes replaced by dashes and PID is 0
	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.FileExists(t, statusFile)

	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)

	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
	assert.Equal(t, "started", statusFileData.StatusContext)
	assert.Equal(t, 0, statusFileData.ProcessID) // PID should be reset to 0
}

func TestFileStatusManager_ResetWorkloadPIDIfMatch_MatchingPID(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create a workload and set its PID
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "started")
	require.NoError(t, err)

	err = manager.SetWorkloadPID(ctx, "test-workload", 12345)
	require.NoError(t, err)

	// Reset with matching PID — should reset to 0
	err = manager.ResetWorkloadPIDIfMatch(ctx, "test-workload", 12345)
	require.NoError(t, err)

	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)
	assert.Equal(t, 0, statusFileData.ProcessID)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
}

func TestFileStatusManager_ResetWorkloadPIDIfMatch_NonMatchingPID(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Create a workload and set its PID to simulate the new process
	err := manager.SetWorkloadStatus(ctx, "test-workload", rt.WorkloadStatusRunning, "started")
	require.NoError(t, err)

	err = manager.SetWorkloadPID(ctx, "test-workload", 99999)
	require.NoError(t, err)

	// Reset with a different (old) PID — should be a no-op
	err = manager.ResetWorkloadPIDIfMatch(ctx, "test-workload", 12345)
	require.NoError(t, err)

	statusFile := filepath.Join(tempDir, "test-workload.json")
	data, err := os.ReadFile(statusFile)
	require.NoError(t, err)

	var statusFileData workloadStatusFile
	err = json.Unmarshal(data, &statusFileData)
	require.NoError(t, err)
	assert.Equal(t, 99999, statusFileData.ProcessID) // PID unchanged
	assert.Equal(t, rt.WorkloadStatusRunning, statusFileData.Status)
}

func TestFileStatusManager_ResetWorkloadPIDIfMatch_NonExistentWorkload(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	// Reset for non-existent workload — should be a no-op
	err := manager.ResetWorkloadPIDIfMatch(ctx, "test-workload", 12345)
	require.NoError(t, err)

	statusFile := filepath.Join(tempDir, "test-workload.json")
	require.NoFileExists(t, statusFile)
}

func TestFileStatusManager_PIDCreateTimePersistence(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	ctx := context.Background()

	require.NoError(t, manager.SetWorkloadStatus(ctx, "ct-workload", rt.WorkloadStatusRunning, ""))
	selfPID := os.Getpid()
	require.NoError(t, manager.SetWorkloadPID(ctx, "ct-workload", selfPID))

	pid, ct, err := manager.GetWorkloadPIDWithCreateTime(ctx, "ct-workload")
	require.NoError(t, err)
	assert.Equal(t, selfPID, pid)
	assert.Greater(t, ct, int64(0))

	require.NoError(t, manager.ResetWorkloadPIDIfMatch(ctx, "ct-workload", selfPID))
	pid, ct, err = manager.GetWorkloadPIDWithCreateTime(ctx, "ct-workload")
	require.NoError(t, err)
	assert.Equal(t, 0, pid)
	assert.Equal(t, int64(0), ct)
}

// TestFileStatusManager_GetWorkload_PIDMigration tests PID migration from legacy PID files to status files
func TestFileStatusManager_GetWorkload_PIDMigration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		pidValue        int
		workloadStatus  rt.WorkloadStatus
		processID       int
		expectMigration bool
		expectPIDFile   bool // whether PID file should exist after operation
	}{
		{
			name:            "no migration when status is not running",
			pidValue:        12345,
			workloadStatus:  rt.WorkloadStatusStopped,
			processID:       0,
			expectMigration: false,
			expectPIDFile:   true,
		},
		{
			name:            "no migration when ProcessID is not 0",
			pidValue:        12345,
			workloadStatus:  rt.WorkloadStatusRunning,
			processID:       98765,
			expectMigration: false,
			expectPIDFile:   true,
		},
		{
			name:            "no migration when no PID file exists",
			pidValue:        0,
			workloadStatus:  rt.WorkloadStatusRunning,
			processID:       0,
			expectMigration: false,
			expectPIDFile:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
			ctx := context.Background()
			workloadName := fmt.Sprintf("test-workload-migration-%d", time.Now().UnixNano()) // unique name to avoid locking conflicts

			// Mock the run config store to return false for exists (not a remote workload)
			mockRunConfigStore.EXPECT().Exists(gomock.Any(), workloadName).Return(false, nil).AnyTimes()
			mockRunConfigStore.EXPECT().GetReader(gomock.Any(), workloadName).Return(nil, httperr.WithCode(errors.New("not found"), http.StatusNotFound)).AnyTimes()

			// Mock GetWorkloadInfo for runtime validation (when status is running after migration)
			if tt.workloadStatus == rt.WorkloadStatusRunning {
				// Mock the container info that would be returned during validation
				containerInfo := rt.ContainerInfo{
					Name:   workloadName,
					Image:  "test-image:latest",
					Status: "running",
					State:  rt.WorkloadStatusRunning,
					Labels: make(map[string]string),
				}
				mockRuntime.EXPECT().GetWorkloadInfo(gomock.Any(), workloadName).Return(containerInfo, nil).AnyTimes()
			}

			// Create status file with specified status and ProcessID
			err := manager.setWorkloadStatusInternal(ctx, workloadName, tt.workloadStatus, "test context", &tt.processID)
			require.NoError(t, err)

			// Call GetWorkload which should trigger migration if conditions are met
			workload, err := manager.GetWorkload(ctx, workloadName)
			require.NoError(t, err)

			// Verify workload properties
			assert.Equal(t, workloadName, workload.Name)
			assert.Equal(t, tt.workloadStatus, workload.Status)

			if tt.expectMigration {
				// Read the status file to verify PID was migrated
				statusFilePath := manager.getStatusFilePath(workloadName)
				data, err := os.ReadFile(statusFilePath)
				require.NoError(t, err)

				var statusFile workloadStatusFile
				err = json.Unmarshal(data, &statusFile)
				require.NoError(t, err)

				assert.Equal(t, tt.pidValue, statusFile.ProcessID, "PID should be migrated to status file")
			} else {
				// Read the status file to verify PID was NOT changed
				statusFilePath := manager.getStatusFilePath(workloadName)
				data, err := os.ReadFile(statusFilePath)
				require.NoError(t, err)

				var statusFile workloadStatusFile
				err = json.Unmarshal(data, &statusFile)
				require.NoError(t, err)

				assert.Equal(t, tt.processID, statusFile.ProcessID, "PID should remain unchanged")
			}
		})
	}
}

// TestFileStatusManager_ListWorkloads_PIDMigration tests PID migration during list operations
func TestFileStatusManager_ListWorkloads_PIDMigration(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Mock runtime to return empty list (no running containers)
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	// Create two workloads: one that should migrate, one that shouldn't
	workloadMigrate := fmt.Sprintf("workload-migrate-%d", time.Now().UnixNano())
	workloadNoMigrate := fmt.Sprintf("workload-no-migrate-%d", time.Now().UnixNano())

	// Mock the run config store for both workloads
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), workloadMigrate).Return(false, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), workloadMigrate).Return(nil, httperr.WithCode(errors.New("not found"), http.StatusNotFound)).AnyTimes()
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), workloadNoMigrate).Return(false, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), workloadNoMigrate).Return(nil, httperr.WithCode(errors.New("not found"), http.StatusNotFound)).AnyTimes()

	// Setup workload that should trigger migration (running + ProcessID = 0)
	err := manager.setWorkloadStatusInternal(ctx, workloadMigrate, rt.WorkloadStatusRunning, "running", &[]int{0}[0])
	require.NoError(t, err)

	// Setup workload that shouldn't trigger migration (running + ProcessID != 0)
	existingPID := 54321
	err = manager.setWorkloadStatusInternal(ctx, workloadNoMigrate, rt.WorkloadStatusRunning, "running", &existingPID)
	require.NoError(t, err)

	// Call ListWorkloads
	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)

	// Clean up PID files after test completes
	require.NoError(t, removePIDFile(workloadMigrate))
	require.NoError(t, removePIDFile(workloadNoMigrate))

	// Should have 2 workloads
	require.Len(t, workloads, 2)

	// Find the workloads in results
	var migrateWorkload, noMigrateWorkload *core.Workload
	for i := range workloads {
		switch workloads[i].Name {
		case workloadMigrate:
			migrateWorkload = &workloads[i]
		case workloadNoMigrate:
			noMigrateWorkload = &workloads[i]
		}
	}

	require.NotNil(t, migrateWorkload, "should find workload that should migrate")
	require.NotNil(t, noMigrateWorkload, "should find workload that should not migrate")

	// Verify migration occurred for first workload
	statusFilePath1 := manager.getStatusFilePath(workloadMigrate)
	data1, err := os.ReadFile(statusFilePath1)
	require.NoError(t, err)

	var statusFile1 workloadStatusFile
	err = json.Unmarshal(data1, &statusFile1)
	require.NoError(t, err)

	// Verify no migration for second workload
	statusFilePath2 := manager.getStatusFilePath(workloadNoMigrate)
	data2, err := os.ReadFile(statusFilePath2)
	require.NoError(t, err)

	var statusFile2 workloadStatusFile
	err = json.Unmarshal(data2, &statusFile2)
	require.NoError(t, err)
	assert.Equal(t, existingPID, statusFile2.ProcessID, "PID should remain unchanged for second workload")
}

func TestFileStatusManager_IsRemoteWorkload_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		configJSON  string
		expected    bool
		setupMock   func(*stateMocks.MockStore)
		expectErr   bool
		expectedErr error
	}{
		{
			name:       "remote workload with URL",
			configJSON: `{"remote_url": "https://example.com"}`,
			expected:   true,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"remote_url": "https://example.com"}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: false,
		},
		{
			name:       "local workload without remote_url field",
			configJSON: `{"name": "test-workload"}`,
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"name": "test-workload"}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: false,
		},
		{
			name:       "edge case - remote_url in string value (false positive with old implementation)",
			configJSON: `{"description": "Set \"remote_url\" in config to enable remote mode"}`,
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"description": "Set \"remote_url\" in config to enable remote mode"}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: false,
		},
		{
			name:       "remote_url field is empty string",
			configJSON: `{"remote_url": ""}`,
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"remote_url": ""}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: false,
		},
		{
			name:       "remote_url field with whitespace only",
			configJSON: `{"remote_url": "   "}`,
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"remote_url": "   "}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: false,
		},
		{
			name:       "workload does not exist",
			configJSON: "",
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(false, nil)
			},
			expectErr:   true,
			expectedErr: rt.ErrWorkloadNotFound,
		},
		{
			name:       "error from Exists call",
			configJSON: "",
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(false, errors.New("store error"))
			},
			expectErr:   true,
			expectedErr: errors.New("store error"),
		},
		{
			name:       "error from GetReader call",
			configJSON: "",
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(nil, errors.New("reader error"))
			},
			expectErr:   true,
			expectedErr: errors.New("reader error"),
		},
		{
			name:       "invalid JSON causes decode error",
			configJSON: `{"invalid": json}`,
			expected:   false,
			setupMock: func(mockStore *stateMocks.MockStore) {
				mockStore.EXPECT().Exists(gomock.Any(), "test-workload").Return(true, nil)
				mockReader := io.NopCloser(strings.NewReader(`{"invalid": json}`))
				mockStore.EXPECT().GetReader(gomock.Any(), "test-workload").Return(mockReader, nil)
			},
			expectErr: true,
			// JSON decode errors don't have a specific error type, just check that it's an error
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			manager, _, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
			ctx := context.Background()

			tt.setupMock(mockRunConfigStore)

			result, err := manager.isRemoteWorkload(ctx, "test-workload")

			if tt.expectErr {
				assert.Error(t, err)
				if tt.expectedErr != nil {
					if tt.expectedErr == rt.ErrWorkloadNotFound {
						assert.Equal(t, rt.ErrWorkloadNotFound, err)
					} else {
						assert.Equal(t, tt.expectedErr.Error(), err.Error())
					}
				}
				assert.False(t, result)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.expected, result, "expected %v, got %v for JSON: %s", tt.expected, result, tt.configJSON)
			}
		})
	}
}

func TestJSONRecovery_ExtraClosingBrace(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	statusFilePath := filepath.Join(tempDir, "test-workload.json")

	// Create corrupted JSON with extra closing brace (the actual bug reported)
	corruptedJSON := `{
  "status": "unauthenticated",
  "status_context": "Token retrieval failed: Post \"https://example.com/.auth/idp/oauth/token\": context canceled",
  "created_at": "2026-01-28T15:53:18.33528-05:00",
  "updated_at": "2026-01-29T16:53:22.2383-05:00",
  "process_id": 11735
}}`

	err := os.WriteFile(statusFilePath, []byte(corruptedJSON), 0o600)
	require.NoError(t, err)

	// Read should recover the file
	statusFile, err := manager.readStatusFile(statusFilePath)
	require.NoError(t, err)
	assert.NotNil(t, statusFile)
	assert.Equal(t, rt.WorkloadStatus("unauthenticated"), statusFile.Status)
	assert.Equal(t, 11735, statusFile.ProcessID)
	assert.Contains(t, statusFile.StatusContext, "Token retrieval failed")

	// Verify the file was auto-repaired
	repairedContent, err := os.ReadFile(statusFilePath)
	require.NoError(t, err)

	// Should now be valid JSON
	var verifyFile workloadStatusFile
	err = json.Unmarshal(repairedContent, &verifyFile)
	assert.NoError(t, err, "repaired file should be valid JSON")
}

func TestJSONRecovery_MissingClosingBrace(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	statusFilePath := filepath.Join(tempDir, "test-workload.json")

	// Create corrupted JSON missing closing brace (truncated file)
	corruptedJSON := `{
  "status": "running",
  "status_context": "Running normally",
  "created_at": "2026-01-28T15:53:18.33528-05:00",
  "updated_at": "2026-01-29T16:53:22.2383-05:00",
  "process_id": 12345`

	err := os.WriteFile(statusFilePath, []byte(corruptedJSON), 0o600)
	require.NoError(t, err)

	// Read should recover the file
	statusFile, err := manager.readStatusFile(statusFilePath)
	require.NoError(t, err)
	assert.NotNil(t, statusFile)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)
	assert.Equal(t, 12345, statusFile.ProcessID)

	// Verify the file was auto-repaired
	repairedContent, err := os.ReadFile(statusFilePath)
	require.NoError(t, err)

	var verifyFile workloadStatusFile
	err = json.Unmarshal(repairedContent, &verifyFile)
	assert.NoError(t, err, "repaired file should be valid JSON")
}

func TestJSONRecovery_ControlCharacters(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	statusFilePath := filepath.Join(tempDir, "test-workload.json")

	// Create JSON with control characters (null bytes, etc.)
	corruptedJSON := "{\x00\n  \"status\": \"running\",\n  \"status_context\": \"test\",\n  \"created_at\": \"2026-01-28T15:53:18.33528-05:00\",\n  \"updated_at\": \"2026-01-29T16:53:22.2383-05:00\",\n  \"process_id\": 12345\n}\x00"

	err := os.WriteFile(statusFilePath, []byte(corruptedJSON), 0o600)
	require.NoError(t, err)

	// Read should recover the file
	statusFile, err := manager.readStatusFile(statusFilePath)
	require.NoError(t, err)
	assert.NotNil(t, statusFile)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)
	assert.Equal(t, 12345, statusFile.ProcessID)
}

func TestJSONRecovery_BackupOnFailure(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	statusFilePath := filepath.Join(tempDir, "test-workload.json")
	backupPath := statusFilePath + ".corrupted"

	// Create completely broken JSON that can't be recovered
	corruptedJSON := `{completely broken not json at all}`

	err := os.WriteFile(statusFilePath, []byte(corruptedJSON), 0o600)
	require.NoError(t, err)

	// Read should fail
	_, err = manager.readStatusFile(statusFilePath)
	assert.Error(t, err)

	// Verify backup file was created
	_, err = os.Stat(backupPath)
	assert.NoError(t, err, "backup file should exist")

	// Verify backup has the corrupted content
	backupContent, err := os.ReadFile(backupPath)
	require.NoError(t, err)
	assert.Equal(t, corruptedJSON, string(backupContent))
}

func TestJSONRecovery_MultipleExtraClosingBraces(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	manager := &fileStatusManager{baseDir: tempDir}
	statusFilePath := filepath.Join(tempDir, "test-workload.json")

	// Create JSON with multiple extra closing braces
	corruptedJSON := `{
  "status": "running",
  "status_context": "test",
  "created_at": "2026-01-28T15:53:18.33528-05:00",
  "updated_at": "2026-01-29T16:53:22.2383-05:00",
  "process_id": 12345
}}}`

	err := os.WriteFile(statusFilePath, []byte(corruptedJSON), 0o600)
	require.NoError(t, err)

	// Read should recover the file
	statusFile, err := manager.readStatusFile(statusFilePath)
	require.NoError(t, err)
	assert.NotNil(t, statusFile)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)
	assert.Equal(t, 12345, statusFile.ProcessID)
}

type typedTestRuntime struct {
	rt.Runtime
	rtType rt.Type
}

func (r typedTestRuntime) RuntimeType() rt.Type {
	return r.rtType
}

func TestFileStatusManager_RuntimeMismatchPreservesHealthyStatus(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	manager.runtime = typedTestRuntime{Runtime: mockRuntime, rtType: rt.TypeDocker}

	ctx := context.Background()
	require.NoError(t, manager.SetWorkloadStatus(ctx, "apple-app", rt.WorkloadStatusRunning, ""))

	// RunConfig records that apple-app is owned by the apple runtime.
	appleConfigJSON := `{"name":"apple-app","container_runtime":"apple"}`
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "apple-app").Return(true, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "apple-app").DoAndReturn(
		func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(appleConfigJSON)), nil
		},
	).AnyTimes()

	// Active Docker runtime lists no containers.
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	assert.Equal(t, rt.WorkloadStatusRunning, workloads[0].Status,
		"Apple workload must not be marked unhealthy when Docker becomes active")
	assert.Contains(t, workloads[0].StatusContext, "apple")

	// Status file on disk must also remain running (not overwritten as unhealthy).
	statusFile, err := manager.readStatusFile(manager.getStatusFilePath("apple-app"))
	require.NoError(t, err)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)

	// GetWorkload should also preserve running without querying Docker for apple-app.
	got, err := manager.GetWorkload(ctx, "apple-app")
	require.NoError(t, err)
	assert.Equal(t, rt.WorkloadStatusRunning, got.Status)
}

func TestFileStatusManager_RuntimeMismatchIgnoresSameNameContainer(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	manager.runtime = typedTestRuntime{Runtime: mockRuntime, rtType: rt.TypeApple}

	ctx := context.Background()
	require.NoError(t, manager.SetWorkloadStatus(ctx, "shared-app", rt.WorkloadStatusRunning, ""))

	// Saved workload is owned by docker.
	dockerConfigJSON := `{"name":"shared-app","container_runtime":"docker"}`
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "shared-app").Return(true, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "shared-app").DoAndReturn(
		func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(dockerConfigJSON)), nil
		},
	).AnyTimes()

	// Active Apple runtime has a stopped container sharing the same name.
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{
		{
			Name:  "shared-app",
			Image: "apple-other:latest",
			State: rt.WorkloadStatusStopped,
			Labels: map[string]string{
				"toolhive":          "true",
				"toolhive-basename": "shared-app",
			},
		},
	}, nil)

	workloads, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, workloads, 1)
	assert.Equal(t, rt.WorkloadStatusRunning, workloads[0].Status,
		"same-name stopped Apple container must not mark saved Docker workload unhealthy")
	assert.NotEqual(t, "apple-other:latest", workloads[0].Package,
		"list must not expose the wrong runtime container's image for the saved workload")
	assert.Contains(t, workloads[0].StatusContext, "docker")

	// Status file on disk must stay running.
	statusFile, err := manager.readStatusFile(manager.getStatusFilePath("shared-app"))
	require.NoError(t, err)
	assert.Equal(t, rt.WorkloadStatusRunning, statusFile.Status)
}

func TestFileStatusManager_RuntimeMismatchPreservesGroupMembership(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	manager.runtime = typedTestRuntime{Runtime: mockRuntime, rtType: rt.TypeApple}

	ctx := context.Background()
	require.NoError(t, manager.SetWorkloadStatus(ctx, "docker-team-app", rt.WorkloadStatusStopped, ""))

	dockerConfigJSON := `{"name":"docker-team-app","container_runtime":"docker","group":"team","image":"ghcr.io/example/mcp:latest","port":8081,"transport":"streamable-http"}`
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "docker-team-app").Return(true, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "docker-team-app").DoAndReturn(
		func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(dockerConfigJSON)), nil
		},
	).AnyTimes()

	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	list, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "team", list[0].Group, "foreign-runtime workload must preserve group membership for group filtering and deletion")
	assert.Equal(t, "ghcr.io/example/mcp:latest", list[0].Package)
	assert.Equal(t, 8081, list[0].Port)
	assert.Equal(t, "http://127.0.0.1:8081/mcp", list[0].URL, "foreign-runtime workload must reconstruct proxy URL")
	assert.Contains(t, list[0].StatusContext, "docker")

	got, err := manager.GetWorkload(ctx, "docker-team-app")
	require.NoError(t, err)
	assert.Equal(t, "team", got.Group)
	assert.Equal(t, "http://127.0.0.1:8081/mcp", got.URL)
	assert.Contains(t, got.StatusContext, "docker")
}

func TestFileStatusManager_RuntimeMismatchToleratesMalformedDisplayMetadata(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	manager.runtime = typedTestRuntime{Runtime: mockRuntime, rtType: rt.TypeApple}

	ctx := context.Background()
	require.NoError(t, manager.SetWorkloadStatus(ctx, "docker-malformed", rt.WorkloadStatusRunning, ""))

	// Non-string label value must not disable runtime ownership detection,
	// group preservation, or URL reconstruction.
	malformedJSON := `{"name":"docker-malformed","container_runtime":"docker","group":"team","image":"ghcr.io/example/mcp:latest","port":8082,"host":"192.168.64.1","transport":"streamable-http","container_labels":{"flag":true,"env":"prod"}}`
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "docker-malformed").Return(true, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "docker-malformed").DoAndReturn(
		func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(malformedJSON)), nil
		},
	).AnyTimes()

	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	list, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, rt.WorkloadStatusRunning, list[0].Status, "malformed label must not mark foreign-runtime workload unhealthy")
	assert.Equal(t, "team", list[0].Group)
	assert.Equal(t, "http://192.168.64.1:8082/mcp", list[0].URL)
	assert.Equal(t, "prod", list[0].Labels["env"])
	assert.Contains(t, list[0].StatusContext, "docker")
}

func TestFileStatusManager_LegacyEmptyContainerRuntimeTreatedAsDockerUnderApple(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, mockRuntime, mockRunConfigStore := newTestFileStatusManager(t, ctrl)
	manager.runtime = typedTestRuntime{Runtime: mockRuntime, rtType: rt.TypeApple}

	ctx := context.Background()
	require.NoError(t, manager.SetWorkloadStatus(ctx, "legacy-docker-app", rt.WorkloadStatusRunning, ""))

	legacyJSON := `{"name":"legacy-docker-app","group":"default","image":"ghcr.io/example/mcp:latest","port":8083,"transport":"streamable-http"}`
	mockRunConfigStore.EXPECT().Exists(gomock.Any(), "legacy-docker-app").Return(true, nil).AnyTimes()
	mockRunConfigStore.EXPECT().GetReader(gomock.Any(), "legacy-docker-app").DoAndReturn(
		func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(legacyJSON)), nil
		},
	).AnyTimes()
	mockRuntime.EXPECT().ListWorkloads(gomock.Any()).Return([]rt.ContainerInfo{}, nil)

	list, err := manager.ListWorkloads(ctx, true, nil)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, rt.WorkloadStatusRunning, list[0].Status, "legacy Docker workload must not be marked unhealthy under Apple runtime")
	assert.Contains(t, list[0].StatusContext, "docker")
}

func TestFileStatusManager_SetWorkloadStatusWithPIDAndSnapshot(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	manager, _, _ := newTestFileStatusManager(t, ctrl)
	ctx := context.Background()

	// Missing status file reports exists=false.
	snap, exists, err := manager.GetWorkloadStatusSnapshot(ctx, "atomic-app")
	require.NoError(t, err)
	assert.False(t, exists)
	assert.Zero(t, snap.ProcessID)

	// Seed a crashed status with an old dead PID, then atomically transition
	// to starting with the current process PID.
	require.NoError(t, manager.SetWorkloadStatus(ctx, "atomic-app", rt.WorkloadStatusError, "crashed"))
	require.NoError(t, manager.SetWorkloadPID(ctx, "atomic-app", 999999999))

	selfPID := os.Getpid()
	require.NoError(t, manager.SetWorkloadStatusWithPID(ctx, "atomic-app", rt.WorkloadStatusStarting, "", selfPID))

	snap, exists, err = manager.GetWorkloadStatusSnapshot(ctx, "atomic-app")
	require.NoError(t, err)
	assert.True(t, exists)
	assert.Equal(t, rt.WorkloadStatusStarting, snap.Status)
	assert.Equal(t, selfPID, snap.ProcessID)
	assert.Greater(t, snap.ProcessCreateTime, int64(0))
}
