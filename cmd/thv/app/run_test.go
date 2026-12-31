// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	runtimeMocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads"
	workloadMocks "github.com/stacklok/toolhive/pkg/workloads/mocks"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
)

func TestDeriveRemoteName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		url      string
		expected string
		wantErr  bool
	}{
		{
			name:     "api.github.com should return github",
			url:      "https://api.github.com",
			expected: "github",
			wantErr:  false,
		},
		{
			name:     "github.com should return github",
			url:      "https://github.com",
			expected: "github",
			wantErr:  false,
		},
		{
			name:     "invalid URL should return error",
			url:      "not-a-url",
			expected: "",
			wantErr:  true,
		},
		{
			name:     "empty URL should return error",
			url:      "",
			expected: "",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := deriveRemoteName(tt.url)

			if tt.wantErr {
				if err == nil {
					t.Errorf("deriveRemoteName() expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("deriveRemoteName() unexpected error: %v", err)
				return
			}

			if got != tt.expected {
				t.Errorf("deriveRemoteName() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestPrepareImportedRunConfig(t *testing.T) {
	t.Parallel()

	t.Run("populates standard labels with actual basename, container name, port, and transport", func(t *testing.T) {
		t.Parallel()
		cfg := &runner.RunConfig{
			Name:          "foo",
			BaseName:      "foo",
			ContainerName: "foo-actual",
			Image:         "ghcr.io/example/mcp:latest",
			Transport:     types.TransportTypeStreamableHTTP,
			Port:          8080,
		}
		rt := stubTypedRuntime{rtType: runtime.TypeApple}
		require.NoError(t, prepareImportedRunConfig(cfg, rt))

		assert.Equal(t, "true", cfg.ContainerLabels[labels.LabelToolHive])
		assert.Equal(t, "foo-actual", cfg.ContainerLabels[labels.LabelName])
		assert.Equal(t, "foo", cfg.ContainerLabels[labels.LabelBaseName])
		assert.Equal(t, "streamable-http", cfg.ContainerLabels[labels.LabelTransport])
		assert.Equal(t, "8080", cfg.ContainerLabels[labels.LabelPort])
		assert.Equal(t, "apple", cfg.ContainerRuntime)
	})

	t.Run("does not pin remote workload to a container runtime", func(t *testing.T) {
		t.Parallel()
		cfg := &runner.RunConfig{
			Name:             "remote-mcp",
			BaseName:         "remote-mcp",
			RemoteURL:        "https://mcp.example.com/mcp",
			ContainerRuntime: "docker",
			Transport:        types.TransportTypeStreamableHTTP,
		}
		rt := stubTypedRuntime{rtType: runtime.TypeApple}
		require.NoError(t, prepareImportedRunConfig(cfg, rt))
		assert.Empty(t, cfg.ContainerRuntime)
	})

	t.Run("rejects reserved internal toolhive labels in imported config", func(t *testing.T) {
		t.Parallel()
		for _, reserved := range []string{
			labels.LabelAuxiliary,
			"toolhive-owner",
			"toolhive-deploy-id",
			"toolhive-proxy-role",
		} {
			cfg := &runner.RunConfig{
				Name:            "foo",
				BaseName:        "foo",
				Image:           "ghcr.io/example/mcp:latest",
				ContainerLabels: map[string]string{reserved: "true"},
			}
			err := prepareImportedRunConfig(cfg, stubTypedRuntime{rtType: runtime.TypeApple})
			require.Error(t, err, "reserved label %q must be rejected", reserved)
			assert.Contains(t, err.Error(), reserved)
		}
	})

	t.Run("rejects overwriting legacy empty container_runtime config under Apple runtime", func(t *testing.T) {
		t.Parallel()
		err := checkImportedSavedOwnership(
			"legacy-docker",
			savedImportOwnership{ContainerName: "legacy-docker"},
			&runner.RunConfig{Name: "legacy-docker", BaseName: "legacy-docker", ContainerName: "legacy-docker"},
			stubTypedRuntime{rtType: runtime.TypeApple},
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TOOLHIVE_RUNTIME=docker")

		require.NoError(t, checkImportedSavedOwnership(
			"legacy-docker",
			savedImportOwnership{ContainerName: "legacy-docker"},
			&runner.RunConfig{Name: "legacy-docker", BaseName: "legacy-docker", ContainerName: "legacy-docker"},
			stubTypedRuntime{rtType: runtime.TypeDocker},
		))
	})
}

type stubAtomicRollbackDeployer struct {
	runtime.Deployer
}

func (stubAtomicRollbackDeployer) HasAtomicDeployRollback() bool {
	return true
}

func TestShouldSkipForegroundCleanup(t *testing.T) {
	t.Parallel()

	setupErr := fmt.Errorf("%w: container already exists", runner.ErrWorkloadSetupFailed)
	otherErr := errors.New("transport exited")

	assert.True(t, shouldSkipForegroundCleanup(setupErr, stubAtomicRollbackDeployer{}),
		"atomic-rollback runtimes (Apple) must skip generic DeleteWorkloads cleanup on setup failure")
	assert.False(t, shouldSkipForegroundCleanup(setupErr, stubTypedRuntime{rtType: runtime.TypeDocker}),
		"Docker/Podman must keep foreground cleanup so post-creation setup failures do not leak containers")
	assert.False(t, shouldSkipForegroundCleanup(otherErr, stubAtomicRollbackDeployer{}),
		"post-setup exits must still run foreground cleanup")
	assert.False(t, shouldSkipForegroundCleanup(nil, stubAtomicRollbackDeployer{}))
}

func TestRunForeground(t *testing.T) {
	tests := []struct {
		name              string
		detachedEnv       string
		runErr            error
		getWorkloadStatus runtime.WorkloadStatus
		getWorkloadErr    error
		expectGetWorkload bool
		expectDelete      bool
	}{
		{
			name:              "skips delete when workload is stopping via thv stop",
			getWorkloadStatus: runtime.WorkloadStatusStopping,
			expectGetWorkload: true,
			expectDelete:      false,
		},
		{
			name:              "skips delete when workload is already stopped via thv stop",
			getWorkloadStatus: runtime.WorkloadStatusStopped,
			expectGetWorkload: true,
			expectDelete:      false,
		},
		{
			name:              "deletes workload on foreground interrupt when status is running",
			getWorkloadStatus: runtime.WorkloadStatusRunning,
			expectGetWorkload: true,
			expectDelete:      true,
		},
		{
			name:              "deletes workload on foreground interrupt when status is unhealthy",
			getWorkloadStatus: runtime.WorkloadStatusUnhealthy,
			expectGetWorkload: true,
			expectDelete:      true,
		},
		{
			name:              "deletes workload when status lookup fails",
			getWorkloadErr:    errors.New("status unavailable"),
			expectGetWorkload: true,
			expectDelete:      true,
		},
		{
			name:              "skips cleanup in detached mode",
			detachedEnv:       "1",
			expectGetWorkload: false,
			expectDelete:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(process.ToolHiveDetachedEnv, tt.detachedEnv)

			ctrl := gomock.NewController(t)
			mockMgr := workloadMocks.NewMockManager(ctrl)

			cfg := &runner.RunConfig{
				Name:     "fetch-foreground",
				BaseName: "fetch-foreground",
			}

			// Simulate signal cancellation (SIGTERM/SIGINT cancels parent ctx before RunWorkload returns).
			ctx, cancel := context.WithCancel(context.Background())
			mockMgr.EXPECT().RunWorkload(ctx, cfg).DoAndReturn(func(_ context.Context, _ *runner.RunConfig) error {
				cancel()
				return tt.runErr
			})

			if tt.expectGetWorkload {
				mockMgr.EXPECT().GetWorkload(gomock.Any(), "fetch-foreground").DoAndReturn(
					func(lookupCtx context.Context, _ string) (core.Workload, error) {
						assert.NoError(t, lookupCtx.Err(), "status check must use a fresh non-cancelled context")
						if tt.getWorkloadErr != nil {
							return core.Workload{}, tt.getWorkloadErr
						}
						return core.Workload{
							Name:   "fetch-foreground",
							Status: tt.getWorkloadStatus,
						}, nil
					},
				)
			}

			if tt.expectDelete {
				mockMgr.EXPECT().DeleteWorkloads(gomock.Any(), []string{"fetch-foreground"}).Return(
					func() error { return nil }, nil,
				)
			}

			err := runForeground(ctx, mockMgr, cfg)
			if tt.runErr != nil {
				require.ErrorIs(t, err, tt.runErr)
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("isWorkloadStoppingOrStopped handles nil manager and empty name", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		assert.False(t, isWorkloadStoppingOrStopped(nil, "fetch-foreground"))
		assert.False(t, isWorkloadStoppingOrStopped(mockMgr, ""))
	})
}

func TestValidateImportedConfigContainerConflict(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("rejects container owned by a different workload", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "foo").Return(runtime.ContainerInfo{
			Name: "foo",
			Labels: map[string]string{
				labels.LabelToolHive: "true",
				labels.LabelBaseName: "bar",
			},
		}, nil)

		cfg := &runner.RunConfig{
			Name:          "foo",
			BaseName:      "foo",
			ContainerName: "foo",
		}
		err := validateImportedConfigContainerConflict(ctx, cfg, mockRT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `belongs to workload "bar"`)
	})

	t.Run("rejects auxiliary container collision", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "inspector").Return(runtime.ContainerInfo{
			Name: "inspector",
			Labels: map[string]string{
				labels.LabelToolHive:  "true",
				labels.LabelAuxiliary: "true",
				labels.LabelBaseName:  "inspector",
			},
		}, nil)

		cfg := &runner.RunConfig{
			Name:          "inspector",
			BaseName:      "inspector",
			ContainerName: "inspector",
		}
		err := validateImportedConfigContainerConflict(ctx, cfg, mockRT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "auxiliary")
	})

	t.Run("rejects re-importing over an existing running container", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "foo").Return(runtime.ContainerInfo{
			Name:  "foo",
			State: runtime.WorkloadStatusRunning,
			Labels: map[string]string{
				labels.LabelToolHive: "true",
				labels.LabelBaseName: "foo",
			},
		}, nil)

		cfg := &runner.RunConfig{
			Name:          "foo",
			BaseName:      "foo",
			ContainerName: "foo",
		}
		err := validateImportedConfigContainerConflict(ctx, cfg, mockRT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "running container")
	})

	t.Run("allows re-importing stopped container owned by the same workload", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "foo").Return(runtime.ContainerInfo{
			Name: "foo",
			Labels: map[string]string{
				labels.LabelToolHive: "true",
				labels.LabelBaseName: "foo",
			},
		}, nil)

		cfg := &runner.RunConfig{
			Name:          "foo",
			BaseName:      "foo",
			ContainerName: "foo",
		}
		require.NoError(t, validateImportedConfigContainerConflict(ctx, cfg, mockRT))
	})

	t.Run("allows absent container", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "fresh").Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound)

		cfg := &runner.RunConfig{
			Name:          "fresh",
			BaseName:      "fresh",
			ContainerName: "fresh",
		}
		require.NoError(t, validateImportedConfigContainerConflict(ctx, cfg, mockRT))
	})

	t.Run("rejects importing a different container ID for an existing basename in runtime", func(t *testing.T) {
		t.Parallel()
		ctrl := gomock.NewController(t)
		mockRT := runtimeMocks.NewMockRuntime(ctrl)
		gomock.InOrder(
			mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "foo-new").Return(runtime.ContainerInfo{}, runtime.ErrWorkloadNotFound),
			mockRT.EXPECT().GetWorkloadInfo(gomock.Any(), "bar").Return(runtime.ContainerInfo{
				Name: "foo",
				Labels: map[string]string{
					labels.LabelToolHive: "true",
					labels.LabelBaseName: "bar",
				},
			}, nil),
		)

		cfg := &runner.RunConfig{
			Name:          "bar",
			BaseName:      "bar",
			ContainerName: "foo-new",
		}
		err := validateImportedConfigContainerConflict(ctx, cfg, mockRT)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `already has container "foo"`)
	})
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestValidateAndRestoreImportedSavedState(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	existing := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "bar",
		BaseName:         "bar",
		ContainerName:    "foo",
		ContainerRuntime: "apple",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, existing.SaveState(ctx))

	// Reject overwriting saved bar (container "foo") with a different container ID "foo-new".
	_, _, err := validateImportedSavedState(ctx, &runner.RunConfig{
		Name:          "bar",
		BaseName:      "bar",
		ContainerName: "foo-new",
	}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `already owns container "foo"`)

	// Snapshot + restore preserves original saved config after a failed re-import.
	prevBytes, hadPrev, err := validateImportedSavedState(ctx, &runner.RunConfig{
		Name:          "bar",
		BaseName:      "bar",
		ContainerName: "foo",
	}, nil)
	require.NoError(t, err)
	require.True(t, hadPrev)

	overwritten := &runner.RunConfig{
		SchemaVersion:    runner.CurrentSchemaVersion,
		Name:             "bar",
		BaseName:         "bar",
		ContainerName:    "foo",
		ContainerRuntime: "apple",
		Image:            "ghcr.io/example/broken:latest",
		Transport:        types.TransportTypeStdio,
	}
	require.NoError(t, overwritten.SaveState(ctx))
	require.NoError(t, importtx.RestoreState(ctx, "bar", prevBytes, hadPrev))

	restored, err := runner.LoadState(ctx, "bar")
	require.NoError(t, err)
	assert.Empty(t, restored.Image, "failed re-import must restore previous saved configuration")

	// Failed fresh import removes the newly written saved state.
	fresh := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "fresh-failed",
		BaseName:      "fresh-failed",
		ContainerName: "fresh-failed",
		Transport:     types.TransportTypeStdio,
	}
	require.NoError(t, fresh.SaveState(ctx))
	require.NoError(t, importtx.RestoreState(ctx, "fresh-failed", nil, false))
	_, err = runner.LoadState(ctx, "fresh-failed")
	assert.Error(t, err, "failed fresh import must remove newly written state")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestImportTransaction_ConcurrentAndDetachedRollback(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()

	// Concurrent imports starting from no saved state: second import is rejected
	// while first is in progress, and first rollback leaves zero persisted state.
	firstCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "race-import",
		BaseName:      "race-import",
		ContainerName: "race-import",
		Image:         "ghcr.io/example/first:v1",
		Transport:     types.TransportTypeStdio,
	}
	txA, err := beginImportTransaction(ctx, firstCfg, nil, nil, false)
	require.NoError(t, err)

	secondCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "race-import",
		BaseName:      "race-import",
		ContainerName: "race-import",
		Image:         "ghcr.io/example/second:v2",
		Transport:     types.TransportTypeStdio,
	}
	_, err = beginImportTransaction(ctx, secondCfg, nil, nil, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in progress")

	require.NoError(t, importtx.Rollback("race-import", txA.AttemptID))
	_, loadErr := runner.LoadState(ctx, "race-import")
	assert.Error(t, loadErr, "failed concurrent imports must leave no failed config persisted")

	// Detached reimport over an existing saved config: child claims attempt and
	// rolls back to original config on startup failure.
	origCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "detached-reimport",
		BaseName:      "detached-reimport",
		ContainerName: "detached-reimport",
		Image:         "ghcr.io/example/good:v1",
		Transport:     types.TransportTypeStdio,
	}
	require.NoError(t, origCfg.SaveState(ctx))

	brokenCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "detached-reimport",
		BaseName:      "detached-reimport",
		ContainerName: "detached-reimport",
		Image:         "ghcr.io/example/broken:v2",
		Transport:     types.TransportTypeStdio,
	}
	txDetached, err := beginImportTransaction(ctx, brokenCfg, nil, nil, true)
	require.NoError(t, err)
	require.NoError(t, importtx.Claim(ctx, "detached-reimport", txDetached.AttemptID))
	require.NoError(t, importtx.Rollback("detached-reimport", txDetached.AttemptID))

	restored, err := runner.LoadState(ctx, "detached-reimport")
	require.NoError(t, err)
	assert.Equal(t, "ghcr.io/example/good:v1", restored.Image, "detached startup failure must restore original config")

	// Compare-and-swap guard: if another operation superseded the saved state,
	// rolling back an older attempt must not overwrite the newer config.
	txOld, err := beginImportTransaction(ctx, brokenCfg, nil, nil, false)
	require.NoError(t, err)
	newerCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "detached-reimport",
		BaseName:      "detached-reimport",
		ContainerName: "detached-reimport",
		Image:         "ghcr.io/example/newer:v3",
		Transport:     types.TransportTypeStdio,
	}
	require.NoError(t, newerCfg.SaveState(ctx))
	require.NoError(t, importtx.Rollback("detached-reimport", txOld.AttemptID))

	stillNewer, err := runner.LoadState(ctx, "detached-reimport")
	require.NoError(t, err)
	assert.Equal(t, "ghcr.io/example/newer:v3", stillNewer.Image, "stale rollback must not overwrite newer saved state")
}

type mockDetachedManagerWithPID struct {
	workloads.Manager
	pid    int
	pidErr error
}

func (m mockDetachedManagerWithPID) WorkloadPID(_ context.Context, _ string) (int, error) {
	return m.pid, m.pidErr
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and env
func TestDetachedImportHandoffAndStaleChildAbort(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockMgr := workloadMocks.NewMockManager(ctrl)

	cfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "handoff-app",
		BaseName:      "handoff-app",
		ContainerName: "handoff-app",
		Image:         "ghcr.io/example/app:v1",
		Transport:     types.TransportTypeStdio,
	}

	var capturedAttemptID string
	var capturedWorkloadName string
	mockMgr.EXPECT().GetWorkload(gomock.Any(), "handoff-app").Return(core.Workload{}, runtime.ErrWorkloadNotFound).AnyTimes()
	mockMgr.EXPECT().RunWorkloadDetached(gomock.Any(), cfg).DoAndReturn(
		func(_ context.Context, _ *runner.RunConfig) error {
			capturedAttemptID = os.Getenv(importtx.AttemptEnv)
			capturedWorkloadName = os.Getenv(importtx.WorkloadEnv)
			return nil
		},
	)

	mgrWithPID := mockDetachedManagerWithPID{Manager: mockMgr, pid: os.Getpid()}
	require.NoError(t, launchDetachedImport(ctx, cfg, nil, mgrWithPID))
	require.NotEmpty(t, capturedAttemptID)
	assert.Equal(t, "handoff-app", capturedWorkloadName)
	assert.Empty(t, os.Getenv(importtx.AttemptEnv))
	assert.Empty(t, os.Getenv(importtx.WorkloadEnv))

	// Overlapping import sees the live child PID recorded before lock release.
	_, err := beginImportTransaction(ctx, cfg, nil, nil, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in progress")

	// Commit the transaction, then verify a stale detached child aborts before
	// invoking RestartWorkloads.
	importtx.Commit("handoff-app")

	t.Setenv(importtx.AttemptEnv, capturedAttemptID)
	t.Setenv(importtx.WorkloadEnv, capturedWorkloadName)
	err = restartSingleWorkload(ctx, mockMgr, "handoff-app", true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no longer active")
	assert.Empty(t, os.Getenv(importtx.AttemptEnv))
	assert.Empty(t, os.Getenv(importtx.WorkloadEnv))

	// Reimporting over any active remote proxy state (running, auth_retrying,
	// unauthenticated, unhealthy, starting) must fail before mutating saved state.
	for _, activeStatus := range []runtime.WorkloadStatus{
		runtime.WorkloadStatusRunning,
		runtime.WorkloadStatusAuthRetrying,
		runtime.WorkloadStatusUnauthenticated,
		runtime.WorkloadStatusUnhealthy,
		runtime.WorkloadStatusStarting,
	} {
		activeMgr := workloadMocks.NewMockManager(ctrl)
		activeMgr.EXPECT().GetWorkload(gomock.Any(), "handoff-app").Return(core.Workload{
			Name:   "handoff-app",
			Remote: true,
			Status: activeStatus,
		}, nil).AnyTimes()
		replacementCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "handoff-app",
			BaseName:      "handoff-app",
			ContainerName: "handoff-app",
			Image:         "ghcr.io/example/app:v2",
			Transport:     types.TransportTypeStdio,
		}
		_, err = beginImportTransaction(ctx, replacementCfg, nil, activeMgr, true)
		require.Error(t, err, "remote status %s must reject reimport", activeStatus)
		assert.Contains(t, err.Error(), "currently active")
	}

	// Reimporting over a stopped local workload whose status drifted to unhealthy
	// (no live supervisor PID and no running container) must be allowed.
	unhealthyLocalMgr := workloadMocks.NewMockManager(ctrl)
	unhealthyLocalMgr.EXPECT().GetWorkload(gomock.Any(), "handoff-app").Return(core.Workload{
		Name:   "handoff-app",
		Remote: false,
		Status: runtime.WorkloadStatusUnhealthy,
	}, nil).AnyTimes()
	unhealthyLocalWithZeroPID := mockDetachedManagerWithPID{Manager: unhealthyLocalMgr, pid: 0}
	require.NoError(t, checkImportedWorkloadNotActive(ctx, unhealthyLocalWithZeroPID, "handoff-app"))

	// Local unhealthy workload with a live supervisor PID must still be rejected.
	if parentPID := os.Getppid(); parentPID > 0 && parentPID != os.Getpid() {
		unhealthyWithLivePID := mockDetachedManagerWithPID{Manager: unhealthyLocalMgr, pid: parentPID}
		liveErr := checkImportedWorkloadNotActive(ctx, unhealthyWithLivePID, "handoff-app")
		require.Error(t, liveErr)
		assert.Contains(t, liveErr.Error(), "active supervisor process")
	}

	saved, loadErr := runner.LoadState(ctx, "handoff-app")
	require.NoError(t, loadErr)
	assert.Equal(t, "ghcr.io/example/app:v1", saved.Image, "rejected active reimport must preserve saved config")

	// When Claim fails because the pending-journal directory is read-only
	// (non-ErrAttemptNotActive), restartSingleWorkload must still roll back
	// the replacement config.
	brokenCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "handoff-app",
		BaseName:      "handoff-app",
		ContainerName: "handoff-app",
		Image:         "ghcr.io/example/app:v-broken",
		Transport:     types.TransportTypeStdio,
	}
	txRO, err := beginImportTransaction(ctx, brokenCfg, nil, nil, true)
	require.NoError(t, err)

	pendingDir := filepath.Join(tmpDir, "state", "toolhive", "import-pending")
	require.NoError(t, os.Chmod(pendingDir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(pendingDir, 0o700) })

	t.Setenv(importtx.AttemptEnv, txRO.AttemptID)
	t.Setenv(importtx.WorkloadEnv, "handoff-app")
	err = restartSingleWorkload(ctx, mockMgr, "handoff-app", true)
	require.Error(t, err)
	assert.NotErrorIs(t, err, importtx.ErrAttemptNotActive)

	require.NoError(t, os.Chmod(pendingDir, 0o700))
	restoredAfterClaimFail, loadErr := runner.LoadState(ctx, "handoff-app")
	require.NoError(t, loadErr)
	assert.Equal(t, "ghcr.io/example/app:v1", restoredAfterClaimFail.Image,
		"non-superseded Claim failure must still roll back saved configuration")
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories
func TestSaveRunConfigCoordinated_RejectsActiveImport(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	importCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "coord-app",
		BaseName:      "coord-app",
		ContainerName: "coord-app",
		Image:         "ghcr.io/example/import:v1",
		Transport:     types.TransportTypeStdio,
	}
	tx, err := beginImportTransaction(ctx, importCfg, nil, nil, false)
	require.NoError(t, err)

	ordinaryCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "coord-app",
		BaseName:      "coord-app",
		ContainerName: "coord-app",
		Image:         "ghcr.io/example/ordinary:v2",
		Transport:     types.TransportTypeStdio,
	}

	// While the import transaction is active, an ordinary run save must be
	// rejected with HTTP 409 Conflict instead of overwriting the in-flight
	// import configuration.
	err = saveRunConfigCoordinated(ctx, ordinaryCfg, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already in progress")
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	loaded, loadErr := runner.LoadState(ctx, "coord-app")
	require.NoError(t, loadErr)
	assert.Equal(t, "ghcr.io/example/import:v1", loaded.Image)

	// Once the import finishes (rolled back), ordinary save succeeds.
	require.NoError(t, importtx.Rollback("coord-app", tx.AttemptID))
	require.NoError(t, saveRunConfigCoordinated(ctx, ordinaryCfg, nil))

	loaded, loadErr = runner.LoadState(ctx, "coord-app")
	require.NoError(t, loadErr)
	assert.Equal(t, "ghcr.io/example/ordinary:v2", loaded.Image)
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG directories and env
func TestLaunchDetachedImport_RollsBackOnPIDHandoffFailure(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
	xdg.Reload()
	t.Cleanup(xdg.Reload)

	ctx := context.Background()
	ctrl := gomock.NewController(t)
	mockMgr := workloadMocks.NewMockManager(ctrl)

	prevCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "handoff-fail",
		BaseName:      "handoff-fail",
		ContainerName: "handoff-fail",
		Image:         "ghcr.io/example/prev:v1",
		Transport:     types.TransportTypeStdio,
	}
	require.NoError(t, prevCfg.SaveState(ctx))

	newCfg := &runner.RunConfig{
		SchemaVersion: runner.CurrentSchemaVersion,
		Name:          "handoff-fail",
		BaseName:      "handoff-fail",
		ContainerName: "handoff-fail",
		Image:         "ghcr.io/example/new:v2",
		Transport:     types.TransportTypeStdio,
	}

	mockMgr.EXPECT().GetWorkload(gomock.Any(), "handoff-fail").Return(core.Workload{}, runtime.ErrWorkloadNotFound).AnyTimes()
	mockMgr.EXPECT().RunWorkloadDetached(gomock.Any(), newCfg).Return(nil)
	mockMgr.EXPECT().StopWorkloads(gomock.Any(), []string{"handoff-fail"}).Return(func() error { return nil }, nil)

	mgrWithPIDFail := mockDetachedManagerWithPID{
		Manager: mockMgr,
		pidErr:  errors.New("pid file unreadable"),
	}
	err := launchDetachedImport(ctx, newCfg, nil, mgrWithPIDFail)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to locate detached child PID")

	// Previous configuration must be restored and no pending import left active.
	restored, loadErr := runner.LoadState(ctx, "handoff-fail")
	require.NoError(t, loadErr)
	assert.Equal(t, "ghcr.io/example/prev:v1", restored.Image)
	assert.False(t, importtx.HasPendingLocked("handoff-fail"))
}

func TestFinishImportAfterFailure(t *testing.T) {
	tests := []struct {
		name       string
		cancelCtx  bool
		err        error
		wantConfig bool
	}{
		{name: "startup failure rolls the import back", err: errors.New("boom"), wantConfig: false},
		{name: "user stop during startup keeps the config", cancelCtx: true, err: context.Canceled, wantConfig: true},
		{name: "restart needed keeps the config", err: runner.ErrContainerExitedRestartNeeded, wantConfig: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			t.Setenv("HOME", tmpDir)
			t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
			t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
			xdg.Reload()
			t.Cleanup(xdg.Reload)

			cfg := &runner.RunConfig{
				SchemaVersion: runner.CurrentSchemaVersion,
				Name:          "stop-during-start",
				BaseName:      "stop-during-start",
				ContainerName: "stop-during-start",
				Image:         "ghcr.io/example/app:v1",
				Transport:     types.TransportTypeStdio,
			}
			tx, err := beginImportTransaction(context.Background(), cfg, nil, nil, false)
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			if tt.cancelCtx {
				cancel()
			}
			defer cancel()

			finishImportAfterFailure(ctx, nil, nil, cfg.BaseName, tx.AttemptID, tt.err)

			_, loadErr := runner.LoadState(context.Background(), cfg.BaseName)
			if tt.wantConfig {
				assert.NoError(t, loadErr, "config must survive")
			} else {
				assert.Error(t, loadErr, "config must be rolled back")
			}
		})
	}
}

type mockManagerWithPIDCreateTime struct {
	workloads.Manager
	pid        int
	createTime int64
	pidErr     error
}

func (m mockManagerWithPIDCreateTime) WorkloadPID(_ context.Context, _ string) (int, error) {
	return m.pid, m.pidErr
}

func (m mockManagerWithPIDCreateTime) WorkloadPIDWithCreateTime(_ context.Context, _ string) (int, int64, error) {
	return m.pid, m.createTime, m.pidErr
}

//nolint:paralleltest // t.Setenv mutates process-wide XDG and HOME directories
func TestFinishImportAfterFailure_CleansUpContainerOnNonAtomicRuntime(t *testing.T) {
	t.Run("new import rolls back config then deletes container", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		cfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "busy-port-app",
			BaseName:      "busy-port-app",
			ContainerName: "busy-port-app",
			Image:         "ghcr.io/example/app:v1",
			Transport:     types.TransportTypeStdio,
		}
		tx, err := beginImportTransaction(ctx, cfg, nil, nil, false)
		require.NoError(t, err)

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		deleted := false
		mockMgr.EXPECT().DeleteWorkloads(gomock.Any(), []string{"busy-port-app"}).DoAndReturn(
			func(delCtx context.Context, _ []string) (workloads.CompletionFunc, error) {
				// Rollback must have already removed the saved config and journal before DeleteWorkloads.
				_, loadErr := runner.LoadState(delCtx, "busy-port-app")
				assert.Error(t, loadErr)
				assert.False(t, importtx.HasPendingLocked("busy-port-app"))
				deleted = true
				return func() error { return nil }, nil
			},
		)

		finishImportAfterFailure(ctx, mockMgr, nil, cfg.BaseName, tx.AttemptID, errors.New("address already in use"))
		assert.True(t, deleted)
		_, loadErr := runner.LoadState(ctx, cfg.BaseName)
		assert.Error(t, loadErr)
	})

	t.Run("replacement import restores previous config before stopping container", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		prevCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "replace-busy-app",
			BaseName:      "replace-busy-app",
			ContainerName: "replace-busy-app",
			Image:         "ghcr.io/example/app:v1",
			Transport:     types.TransportTypeStdio,
		}
		require.NoError(t, prevCfg.SaveState(ctx))

		newCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "replace-busy-app",
			BaseName:      "replace-busy-app",
			ContainerName: "replace-busy-app",
			Image:         "ghcr.io/example/app:v2",
			Transport:     types.TransportTypeStdio,
		}
		tx, err := beginImportTransaction(ctx, newCfg, nil, nil, false)
		require.NoError(t, err)

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		// Only StopWorkloads is called (after rollback restores v1 and settles
		// the journal, so StopWorkloads's RemoveForWorkload cannot disarm rollback).
		mockMgr.EXPECT().StopWorkloads(gomock.Any(), []string{"replace-busy-app"}).DoAndReturn(
			func(stopCtx context.Context, _ []string) (workloads.CompletionFunc, error) {
				saved, loadErr := runner.LoadState(stopCtx, "replace-busy-app")
				assert.NoError(t, loadErr)
				if loadErr == nil {
					assert.Equal(t, "ghcr.io/example/app:v1", saved.Image)
				}
				importtx.RemoveForWorkload("replace-busy-app")
				return func() error { return nil }, nil
			},
		)

		finishImportAfterFailure(ctx, mockMgr, nil, newCfg.BaseName, tx.AttemptID, errors.New("address already in use"))

		restored, loadErr := runner.LoadState(ctx, newCfg.BaseName)
		require.NoError(t, loadErr)
		assert.Equal(t, "ghcr.io/example/app:v1", restored.Image)
	})

	t.Run("atomic rollback runtime skips container cleanup on ErrWorkloadSetupFailed", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		cfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "atomic-fail-app",
			BaseName:      "atomic-fail-app",
			ContainerName: "atomic-fail-app",
			Image:         "ghcr.io/example/app:v1",
			Transport:     types.TransportTypeStdio,
		}
		tx, err := beginImportTransaction(ctx, cfg, nil, nil, false)
		require.NoError(t, err)

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		// Neither StopWorkloads nor DeleteWorkloads should be called.
		setupErr := fmt.Errorf("%w: deploy failed", runner.ErrWorkloadSetupFailed)
		finishImportAfterFailure(ctx, mockMgr, stubAtomicRollbackDeployer{}, cfg.BaseName, tx.AttemptID, setupErr)

		_, loadErr := runner.LoadState(ctx, cfg.BaseName)
		assert.Error(t, loadErr)
	})

	t.Run("superseded import skips container cleanup", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		cfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "superseded-app",
			BaseName:      "superseded-app",
			ContainerName: "superseded-app",
			Image:         "ghcr.io/example/app:v1",
			Transport:     types.TransportTypeStdio,
		}
		tx, err := beginImportTransaction(ctx, cfg, nil, nil, false)
		require.NoError(t, err)

		// Another writer overwrites the saved config after our import staged it.
		otherCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "superseded-app",
			BaseName:      "superseded-app",
			ContainerName: "superseded-app",
			Image:         "ghcr.io/example/other:v2",
			Transport:     types.TransportTypeStdio,
		}
		require.NoError(t, otherCfg.SaveState(ctx))

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		// Neither StopWorkloads nor DeleteWorkloads may be called because another writer owns the config.
		finishImportAfterFailure(ctx, mockMgr, nil, cfg.BaseName, tx.AttemptID, errors.New("address already in use"))

		saved, loadErr := runner.LoadState(ctx, cfg.BaseName)
		require.NoError(t, loadErr)
		assert.Equal(t, "ghcr.io/example/other:v2", saved.Image)
	})

	t.Run("failed remote import rolls back config without deleting local containers", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		remoteCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "foo-123",
			BaseName:      "foo-123",
			RemoteURL:     "https://mcp.example.com/mcp",
			Transport:     types.TransportTypeStreamableHTTP,
		}
		tx, err := beginImportTransaction(ctx, remoteCfg, nil, nil, false)
		require.NoError(t, err)

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		// Neither StopWorkloads nor DeleteWorkloads may be called for a remote import.
		finishImportAfterFailure(ctx, mockMgr, nil, remoteCfg.BaseName, tx.AttemptID, errors.New("invalid session_ttl"))

		_, loadErr := runner.LoadState(ctx, remoteCfg.BaseName)
		assert.Error(t, loadErr)
	})

	t.Run("rollback restoration failure retains journal and skips cleanup", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod read-only does not block root")
		}
		tmpDir := t.TempDir()
		t.Setenv("HOME", tmpDir)
		t.Setenv("XDG_STATE_HOME", filepath.Join(tmpDir, "state"))
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmpDir, "data"))
		xdg.Reload()
		t.Cleanup(xdg.Reload)

		ctx := context.Background()
		prevCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "ro-restore-app",
			BaseName:      "ro-restore-app",
			ContainerName: "ro-restore-app",
			Image:         "ghcr.io/example/app:v1",
			Transport:     types.TransportTypeStdio,
		}
		require.NoError(t, prevCfg.SaveState(ctx))

		newCfg := &runner.RunConfig{
			SchemaVersion: runner.CurrentSchemaVersion,
			Name:          "ro-restore-app",
			BaseName:      "ro-restore-app",
			ContainerName: "ro-restore-app",
			Image:         "ghcr.io/example/app:v2",
			Transport:     types.TransportTypeStdio,
		}
		tx, err := beginImportTransaction(ctx, newCfg, nil, nil, false)
		require.NoError(t, err)

		// Make the saved-runconfig directory read-only so RestoreState fails.
		runConfigDir := filepath.Join(xdg.StateHome, "toolhive", "runconfigs")
		require.DirExists(t, runConfigDir)
		require.NoError(t, os.Chmod(runConfigDir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(runConfigDir, 0o700) })

		ctrl := gomock.NewController(t)
		mockMgr := workloadMocks.NewMockManager(ctrl)
		// Neither StopWorkloads nor DeleteWorkloads may be called when rollback fails.
		finishImportAfterFailure(ctx, mockMgr, nil, newCfg.BaseName, tx.AttemptID, errors.New("address already in use"))

		assert.True(t, importtx.HasPendingLocked(newCfg.BaseName), "pending recovery journal must be retained when rollback fails")
	})
}

type mockManagerWithStatusSnapshot struct {
	workloads.Manager
	snap   statuses.StatusSnapshot
	exists bool
	err    error
}

func (m mockManagerWithStatusSnapshot) WorkloadStatusSnapshot(_ context.Context, _ string) (statuses.StatusSnapshot, bool, error) {
	return m.snap, m.exists, m.err
}

func TestCheckImportedWorkloadNotActive_SnapshotPreventsStartupRace(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	ctrl := gomock.NewController(t)

	// Snapshot observes prior `stopped` state with a dead PID, and GetWorkload
	// then observes `starting` from a concurrent startup that began right after.
	// The dead PID from the earlier `stopped` snapshot must NOT excuse the new `starting` status.
	baseMgr := workloadMocks.NewMockManager(ctrl)
	baseMgr.EXPECT().GetWorkload(gomock.Any(), "raced-start-app").Return(core.Workload{
		Name:   "raced-start-app",
		Remote: false,
		Status: runtime.WorkloadStatusStarting,
	}, nil)

	snapMgr := mockManagerWithStatusSnapshot{
		Manager: baseMgr,
		exists:  true,
		snap: statuses.StatusSnapshot{
			Status:    runtime.WorkloadStatusStopped,
			ProcessID: 999999999,
		},
	}

	err := checkImportedWorkloadNotActive(ctx, snapMgr, "raced-start-app")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "currently active")
}

func TestCheckImportedWorkloadNotActive_LocalStartingAndPIDReuse(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	ctrl := gomock.NewController(t)

	startingLocalMgr := workloadMocks.NewMockManager(ctrl)
	startingLocalMgr.EXPECT().GetWorkload(gomock.Any(), "killed-start-app").Return(core.Workload{
		Name:   "killed-start-app",
		Remote: false,
		Status: runtime.WorkloadStatusStarting,
	}, nil).AnyTimes()

	// Dead recorded supervisor PID with local `starting` status must not block re-import.
	deadPIDMgr := mockManagerWithPIDCreateTime{Manager: startingLocalMgr, pid: 999999999}
	require.NoError(t, checkImportedWorkloadNotActive(ctx, deadPIDMgr, "killed-start-app"))

	// Missing PID (0) with local `starting` status may belong to a live startup
	// before its PID is persisted, so it must stay blocked.
	zeroPIDMgr := mockManagerWithPIDCreateTime{Manager: startingLocalMgr, pid: 0}
	zeroErr := checkImportedWorkloadNotActive(ctx, zeroPIDMgr, "killed-start-app")
	require.Error(t, zeroErr)
	assert.Contains(t, zeroErr.Error(), "currently active")

	parentPID := os.Getppid()
	if parentPID > 0 && parentPID != os.Getpid() {
		parentCT := process.CreateTime(parentPID)
		if parentCT > 0 {
			// Matching PID + create time is treated as an active supervisor.
			liveMgr := mockManagerWithPIDCreateTime{
				Manager:    startingLocalMgr,
				pid:        parentPID,
				createTime: parentCT,
			}
			liveErr := checkImportedWorkloadNotActive(ctx, liveMgr, "killed-start-app")
			require.Error(t, liveErr)
			assert.Contains(t, liveErr.Error(), "active supervisor process")

			// Mismatched create time (PID reused after reboot) must NOT block re-import.
			reusedPIDMgr := mockManagerWithPIDCreateTime{
				Manager:    startingLocalMgr,
				pid:        parentPID,
				createTime: parentCT - 10_000,
			}
			require.NoError(t, checkImportedWorkloadNotActive(ctx, reusedPIDMgr, "killed-start-app"))
		}
	}
}
