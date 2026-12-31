// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package workloads contains high-level logic for managing the lifecycle of
// ToolHive-managed containers.
package workloads

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"
	"golang.org/x/sync/errgroup"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/auth/oauth"
	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/config"
	ct "github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin" // registers runtimes
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/secrets"
	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/workloads/lister"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
	"github.com/stacklok/toolhive/pkg/workloads/types"
	workloaderrors "github.com/stacklok/toolhive/pkg/workloads/types/errors"
)

// CompletionFunc is a function that can be called to wait for an async operation to complete.
// Call this function to block until the operation finishes and get the final error result.
// If you don't call it, the operation continues in the background.
type CompletionFunc func() error

// Manager is responsible for managing the state of ToolHive-managed containers.
// NOTE: This interface may be split up in future PRs, in particular, operations
// which are only relevant to the CLI/API use case will be split out.
//
//go:generate mockgen -destination=mocks/mock_manager.go -package=mocks github.com/stacklok/toolhive/pkg/workloads Manager
type Manager interface {
	// GetWorkload retrieves details of the named workload including its status.
	GetWorkload(ctx context.Context, workloadName string) (core.Workload, error)
	// ListWorkloads retrieves the states of all workloads.
	// The `listAll` parameter determines whether to include workloads that are not running.
	// The optional `labelFilters` parameter allows filtering workloads by labels (format: key=value).
	ListWorkloads(ctx context.Context, listAll bool, labelFilters ...string) ([]core.Workload, error)
	// DeleteWorkloads deletes the specified workloads by name.
	// Returns a CompletionFunc that can be called to wait for the operation to complete.
	// The operation runs asynchronously unless the CompletionFunc is called.
	DeleteWorkloads(ctx context.Context, names []string) (CompletionFunc, error)
	// StopWorkloads stops the specified workloads by name.
	// Returns a CompletionFunc that can be called to wait for the operation to complete.
	// The operation runs asynchronously unless the CompletionFunc is called.
	StopWorkloads(ctx context.Context, names []string) (CompletionFunc, error)
	// RunWorkload runs a container in the foreground.
	RunWorkload(ctx context.Context, runConfig *runner.RunConfig) error
	// RunWorkloadDetached runs a container in the background.
	RunWorkloadDetached(ctx context.Context, runConfig *runner.RunConfig) error
	// RestartWorkloads restarts the specified workloads by name.
	// Returns a CompletionFunc that can be called to wait for the operation to complete.
	// The operation runs asynchronously unless the CompletionFunc is called.
	RestartWorkloads(ctx context.Context, names []string, foreground bool) (CompletionFunc, error)
	// UpdateWorkload updates a workload by stopping, deleting, and recreating it.
	// Returns a CompletionFunc that can be called to wait for the operation to complete.
	// The operation runs asynchronously unless the CompletionFunc is called.
	UpdateWorkload(ctx context.Context, workloadName string, newConfig *runner.RunConfig) (CompletionFunc, error)
	// GetLogs retrieves the logs of a container.
	// The lines parameter specifies the maximum number of lines to return from the end of the logs.
	// If lines is 0, all logs are returned.
	GetLogs(ctx context.Context, containerName string, follow bool, lines int) (string, error)
	// GetProxyLogs retrieves the proxy logs from the filesystem.
	// The lines parameter specifies the maximum number of lines to return from the end of the logs.
	// If lines is 0, all logs are returned.
	GetProxyLogs(ctx context.Context, workloadName string, lines int) (string, error)
	// MoveToGroup moves the specified workloads from one group to another by updating their runconfig.
	MoveToGroup(ctx context.Context, workloadNames []string, groupFrom string, groupTo string) error
	// ListWorkloadsInGroup returns all workload names that belong to the specified group, including stopped workloads.
	ListWorkloadsInGroup(ctx context.Context, groupName string) ([]string, error)
	// ListWorkloadsUsingSecret returns all workload names that use the specified secret.
	// This is useful for warning users when updating or deleting secrets that are in use.
	ListWorkloadsUsingSecret(ctx context.Context, secretName string) ([]string, error)
	// DoesWorkloadExist checks if a workload with the given name exists.
	DoesWorkloadExist(ctx context.Context, workloadName string) (bool, error)
}

// DefaultManager is the default implementation of the Manager interface.
type DefaultManager struct {
	// OAuthOutput opts the CLI into collecting prompts for WaitForOAuthPrompts.
	OAuthOutput io.Writer
	oauthMu     sync.Mutex
	prompts     []oauthPrompt

	runtime        rt.Runtime
	statuses       statuses.StatusManager
	configProvider config.Provider

	retryConfig     *retryConfig
	newRunner       mcpRunnerFactory
	detachedSpawner detachedProcessSpawner
	portFreer       portFreer
}

// mcpRunner is the subset of *runner.Runner that RunWorkload's retry loop
// depends on. It exists only to make the retry loop unit-testable; it is
// not part of the workloads package's public API.
type mcpRunner interface {
	Run(ctx context.Context) error
}

// mcpRunnerFactory constructs an mcpRunner for one attempt of the retry loop.
type mcpRunnerFactory func(*runner.RunConfig, statuses.StatusManager) mcpRunner

// detachedProcessSpawner starts the detached process that backs
// RunWorkloadDetached and returns its PID. In production it re-execs the
// current binary (os.Executable) with `start <basename> --foreground` and
// detaches the child via getSysProcAttr (setsid on Unix, a detached process
// group on Windows) — that detachment is what makes orphaned children
// possible under `go test`, which is the bug this seam exists to defuse.
// Tests override this with a no-op so the test binary does not re-exec
// itself.
type detachedProcessSpawner func(ctx context.Context, runConfig *runner.RunConfig) (pid int, err error)

// portFreer kills an orphaned ToolHive proxy still holding a workload's proxy
// port. In production it is freePortHolderIfNeeded; tests override it to observe
// the stop/delete fallback without making real OS calls.
type portFreer func(ctx context.Context, runConfig *runner.RunConfig)

// retryConfig bundles the RunWorkload retry loop's tunable parameters.
type retryConfig struct {
	maxRetries         int
	initialDelay       time.Duration
	maxBackoff         time.Duration
	stableRunThreshold time.Duration
}

// defaultRetryConfig returns the production retry parameters.
func defaultRetryConfig() retryConfig {
	return retryConfig{
		maxRetries:         10,
		initialDelay:       5 * time.Second,
		maxBackoff:         60 * time.Second,
		stableRunThreshold: 30 * time.Second,
	}
}

// retryConfigOrDefault returns the manager's retryConfig if set, otherwise defaults.
func (d *DefaultManager) retryConfigOrDefault() retryConfig {
	if d.retryConfig == nil {
		return defaultRetryConfig()
	}
	return *d.retryConfig
}

// newRunnerOrDefault returns the manager's runner factory if set, otherwise wraps runner.NewRunner.
func (d *DefaultManager) newRunnerOrDefault() mcpRunnerFactory {
	if d.newRunner != nil {
		return d.newRunner
	}
	return func(rc *runner.RunConfig, sm statuses.StatusManager) mcpRunner {
		return runner.NewRunner(rc, sm)
	}
}

// detachedSpawnerOrDefault returns the manager's detached spawner if set,
// otherwise the production default that re-execs the current binary.
func (d *DefaultManager) detachedSpawnerOrDefault() detachedProcessSpawner {
	if d.detachedSpawner != nil {
		return d.detachedSpawner
	}
	return d.spawnDetached
}

// portFreerOrDefault returns the manager's port freer if set, otherwise the
// production default that frees the proxy port via freePortHolderIfNeeded.
func (d *DefaultManager) portFreerOrDefault() portFreer {
	if d.portFreer != nil {
		return d.portFreer
	}
	return d.freePortHolderIfNeeded
}

// ErrWorkloadNotRunning is returned when a container cannot be found by name.
var ErrWorkloadNotRunning = fmt.Errorf("workload not running")

const (
	// AsyncOperationTimeout is the timeout for async workload operations
	AsyncOperationTimeout = 5 * time.Minute
)

// NewManager creates a new container manager instance.
func NewManager(ctx context.Context) (*DefaultManager, error) {
	runtime, err := ct.NewFactory().Create(ctx)
	if err != nil {
		return nil, err
	}

	statusManager, err := statuses.NewStatusManager(runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create status manager: %w", err)
	}

	return &DefaultManager{
		runtime:        runtime,
		statuses:       statusManager,
		configProvider: config.NewDefaultProvider(),
	}, nil
}

// NewManagerWithProvider creates a new container manager instance with a custom config provider.
func NewManagerWithProvider(ctx context.Context, configProvider config.Provider) (Manager, error) {
	runtime, err := ct.NewFactory().Create(ctx)
	if err != nil {
		return nil, err
	}

	statusManager, err := statuses.NewStatusManager(runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create status manager: %w", err)
	}

	return &DefaultManager{
		runtime:        runtime,
		statuses:       statusManager,
		configProvider: configProvider,
	}, nil
}

// NewManagerFromRuntime creates a new container manager instance from an existing runtime.
func NewManagerFromRuntime(runtime rt.Runtime) (Manager, error) {
	statusManager, err := statuses.NewStatusManager(runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create status manager: %w", err)
	}

	return &DefaultManager{
		runtime:        runtime,
		statuses:       statusManager,
		configProvider: config.NewDefaultProvider(),
	}, nil
}

// GetWorkload retrieves details of the named workload including its status.
func (d *DefaultManager) GetWorkload(ctx context.Context, workloadName string) (core.Workload, error) {
	// For the sake of minimizing changes, delegate to the status manager.
	// Whether this method should still belong to the workload manager is TBD.
	return d.statuses.GetWorkload(ctx, workloadName)
}

// GetWorkloadAsVMCPBackend retrieves a workload and converts it to a vmcp.Backend.
// This method eliminates indirection by directly returning the vmcp.Backend type
// needed by vmcp workload discovery, avoiding the need for callers to convert
// from core.Workload to vmcp.Backend.
// Returns nil if the workload exists but is not accessible (e.g., no URL).
func (d *DefaultManager) GetWorkloadAsVMCPBackend(ctx context.Context, workloadName string) (*vmcp.Backend, error) {
	workload, err := d.statuses.GetWorkload(ctx, workloadName)
	if err != nil {
		return nil, err
	}

	// Skip workloads without a URL (not accessible)
	if workload.URL == "" {
		slog.Debug("skipping workload without URL", "workload", workloadName)
		return nil, nil
	}

	// Map workload status to backend health status
	healthStatus := mapWorkloadStatusToVMCPHealth(workload.Status)

	// Use ProxyMode instead of TransportType to reflect how ToolHive is exposing the workload.
	// For stdio MCP servers, ToolHive proxies them via SSE or streamable-http.
	// ProxyMode tells us which transport the vmcp client should use.
	transportType := workload.ProxyMode
	if transportType == "" {
		// Fallback to TransportType if ProxyMode is not set (for direct transports)
		transportType = workload.TransportType.String()
	}

	backend := &vmcp.Backend{
		ID:            workload.Name,
		Name:          workload.Name,
		BaseURL:       workload.URL,
		TransportType: transportType,
		HealthStatus:  healthStatus,
		Metadata:      make(map[string]string),
	}

	// Copy user labels to metadata first
	for k, v := range workload.Labels {
		backend.Metadata[k] = v
	}

	// Set system metadata (these override user labels to prevent conflicts)
	backend.Metadata["workload_status"] = string(workload.Status)

	return backend, nil
}

// mapWorkloadStatusToVMCPHealth converts a WorkloadStatus to a vmcp BackendHealthStatus.
func mapWorkloadStatusToVMCPHealth(status rt.WorkloadStatus) vmcp.BackendHealthStatus {
	switch status {
	case rt.WorkloadStatusRunning:
		return vmcp.BackendHealthy
	case rt.WorkloadStatusUnhealthy:
		return vmcp.BackendUnhealthy
	case rt.WorkloadStatusStopped, rt.WorkloadStatusError, rt.WorkloadStatusStopping, rt.WorkloadStatusRemoving:
		return vmcp.BackendUnhealthy
	case rt.WorkloadStatusStarting, rt.WorkloadStatusUnknown:
		return vmcp.BackendUnknown
	case rt.WorkloadStatusUnauthenticated:
		return vmcp.BackendUnauthenticated
	case rt.WorkloadStatusAuthRetrying:
		// Token refresh is in transient retry; the workload may yet recover
		// without operator intervention. Map to BackendDegraded so vmcp
		// distinguishes this from the terminal Unauthenticated case and
		// keeps the backend in tool-discovery aggregation — tool invocation
		// will still fail with 503 until the token refresh recovers, but
		// discovery callers see the backend's capabilities throughout.
		return vmcp.BackendDegraded
	case rt.WorkloadStatusPolicyStopped:
		return vmcp.BackendUnhealthy
	default:
		return vmcp.BackendUnknown
	}
}

// DoesWorkloadExist checks if a workload with the given name exists.
func (d *DefaultManager) DoesWorkloadExist(ctx context.Context, workloadName string) (bool, error) {
	// check if workload exists by trying to get it
	workload, err := d.statuses.GetWorkload(ctx, workloadName)
	if err != nil {
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("failed to check if workload exists: %w", err)
	}

	// now check if the workload is not in error
	if workload.Status == rt.WorkloadStatusError {
		return false, nil
	}
	return true, nil
}

// ListWorkloads retrieves the states of all workloads.
func (d *DefaultManager) ListWorkloads(ctx context.Context, listAll bool, labelFilters ...string) ([]core.Workload, error) {
	l := lister.NewFromStatusManager(d.statuses, lister.WithRunConfigLoader(loadListerRunConfig))
	return l.ListWorkloads(ctx, listAll, labelFilters...)
}

// StopWorkloads stops the specified workloads by name.
func (d *DefaultManager) StopWorkloads(ctx context.Context, names []string) (CompletionFunc, error) {
	// Validate all workload names to prevent path traversal attacks
	for _, name := range names {
		if err := fileutils.ValidateWorkloadNameForPath(name); err != nil {
			return nil, fmt.Errorf("invalid workload name '%s': %w", name, err)
		}
	}
	if err := d.preflightRuntimeOwnership(ctx, names); err != nil {
		return nil, err
	}

	group, gctx := errgroup.WithContext(ctx)
	// Process each workload
	for _, name := range names {
		group.Go(func() error {
			return d.stopSingleWorkload(gctx, name)
		})
	}

	return group.Wait, nil
}

// stopSingleWorkload stops a single workload (container or remote)
func (d *DefaultManager) stopSingleWorkload(ctx context.Context, name string) error {
	// Create a child context with a longer timeout
	childCtx, cancel := context.WithTimeout(ctx, AsyncOperationTimeout)
	defer cancel()

	// First, try to load the run configuration to check if it's a remote workload
	runConfig, err := runner.LoadState(childCtx, name)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return d.stopContainerWorkloadWithOwnership(childCtx, name, nil, nil)
		}
		ownership, ownErr := loadSavedWorkloadOwnership(childCtx, name)
		if ownErr != nil {
			return ownErr
		}
		if ownership != nil && ownership.RemoteURL != "" {
			slog.Warn("failed to load full saved configuration for remote workload; stopping with minimal ownership metadata",
				"workload", name, "error", err)
			return d.stopRemoteWorkload(childCtx, name, minimalRemoteRunConfig(name, ownership))
		}
		return d.stopContainerWorkloadWithOwnership(childCtx, name, nil, ownership)
	}

	// Check if this is a remote workload
	if runConfig.RemoteURL != "" {
		return d.stopRemoteWorkload(childCtx, name, runConfig)
	}

	// This is a container-based workload
	return d.stopContainerWorkloadWithOwnership(childCtx, name, runConfig, ownershipFromRunConfig(runConfig))
}

// stopRemoteWorkload stops a remote workload
func (d *DefaultManager) stopRemoteWorkload(ctx context.Context, name string, runConfig *runner.RunConfig) error {
	slog.Debug("stopping remote workload", "workload", name)

	// A remote workload's proxy can outlive its recorded status (e.g. the status
	// file went missing), so we always try to free an orphaned proxy below — only
	// the status transitions and client-config cleanup are gated on the workload
	// being active, meaning its status is one its proxy keeps running in.
	workload, err := d.statuses.GetWorkload(ctx, name)
	if err != nil && !errors.Is(err, rt.ErrWorkloadNotFound) {
		return fmt.Errorf("failed to find workload %s: %w", name, err)
	}
	active := err == nil && remoteProxyActive(workload.Status)
	switch {
	case err != nil:
		// Status is gone (e.g. a missing status file); don't fail the operation,
		// but still free an orphaned proxy below.
		slog.Warn("failed to stop workload", "workload", name, "error", err)
	case !active:
		slog.Warn("Failed to stop workload", "workload", name, "error", ErrWorkloadNotRunning)
	}

	if active {
		if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStopping, ""); err != nil {
			slog.Debug("failed to set workload status to stopping", "workload", name, "error", err)
		}
	}

	// Stop the proxy and free its port even when the status is missing or not
	// running — an orphaned proxy can still be holding the port.
	if runConfig.BaseName != "" {
		d.ensureProxyStopped(ctx, name, runConfig.BaseName, runConfig)
		// A stop during an import is not a failed import: keep the imported
		// config and settle the journal here, because the detached child cannot
		// when it is terminated without running its signal handler (Windows).
		importtx.RemoveForWorkload(runConfig.BaseName)
	}

	if active {
		// For remote workloads we only need to clean up client configurations; the
		// saved state is preserved for restart capability.
		if err := removeClientConfigurations(name, false); err != nil {
			slog.Warn("failed to remove client configurations", "error", err)
		} else {
			slog.Debug("client configurations removed", "workload", name)
		}
		if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStopped, ""); err != nil {
			slog.Debug("failed to set workload status to stopped", "workload", name, "error", err)
		}
		slog.Debug("remote workload stopped", "workload", name)
	}
	return nil
}

// IsActiveWorkloadStatus reports whether a workload's supervisor/proxy remains
// active in the given status (starting, running, unhealthy, auth_retrying, or
// unauthenticated).
func IsActiveWorkloadStatus(status rt.WorkloadStatus) bool {
	switch status {
	case rt.WorkloadStatusStarting, rt.WorkloadStatusRunning, rt.WorkloadStatusUnhealthy,
		rt.WorkloadStatusAuthRetrying, rt.WorkloadStatusUnauthenticated:
		return true
	case rt.WorkloadStatusStopping, rt.WorkloadStatusStopped, rt.WorkloadStatusRemoving,
		rt.WorkloadStatusError, rt.WorkloadStatusPolicyStopped, rt.WorkloadStatusUnknown:
		return false
	default:
		return false
	}
}

// remoteProxyActive reports whether a remote workload's proxy keeps running in the
// given status, so stopping it must mark it stopped and remove its client
// configuration.
func remoteProxyActive(status rt.WorkloadStatus) bool {
	return IsActiveWorkloadStatus(status)
}

// stopContainerWorkload stops a container-based workload. runConfig may be nil
// when the run config could not be loaded; it is used only for port-based proxy
// cleanup when the tracked PID is unavailable.
func (d *DefaultManager) stopContainerWorkload(ctx context.Context, name string, runConfig *runner.RunConfig) error {
	return d.stopContainerWorkloadWithOwnership(ctx, name, runConfig, ownershipFromRunConfig(runConfig))
}

func (d *DefaultManager) stopContainerWorkloadWithOwnership(
	ctx context.Context,
	name string,
	runConfig *runner.RunConfig,
	ownership *savedWorkloadOwnership,
) error {
	if err := d.checkOwnershipRuntimeMismatch(name, ownership); err != nil {
		return err
	}

	container, err := d.lookupWorkloadContainer(ctx, name, ownership)
	if err != nil {
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			// Log but don't fail the entire operation for not found containers
			slog.Warn("failed to stop workload", "workload", name, "error", err)
			return nil
		}
		return fmt.Errorf("failed to find workload %s: %w", name, err)
	}

	if err := d.verifyCanonicalRuntimeOwnership(ctx, name, ownership, &container); err != nil {
		return err
	}

	running := container.IsRunning()
	if !running {
		// Log but don't fail the entire operation for not running containers
		slog.Warn("Failed to stop workload", "workload", name, "error", ErrWorkloadNotRunning)
		return nil
	}

	// Transition workload to `stopping` state.
	if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStopping, ""); err != nil {
		slog.Debug("failed to set workload status to stopping", "workload", name, "error", err)
	}

	// Use the existing stopWorkloads method for container workloads
	return d.stopSingleContainerWorkload(ctx, &container, runConfig)
}

func (d *DefaultManager) setStartingStatusWithPID(ctx context.Context, baseName, contextMsg string) error {
	pid := os.Getpid()
	if setter, ok := d.statuses.(statuses.StatusWithPIDSetter); ok {
		return setter.SetWorkloadStatusWithPID(ctx, baseName, rt.WorkloadStatusStarting, contextMsg, pid)
	}
	if err := d.statuses.SetWorkloadStatus(ctx, baseName, rt.WorkloadStatusStarting, contextMsg); err != nil {
		return err
	}
	if err := d.statuses.SetWorkloadPID(ctx, baseName, pid); err != nil {
		slog.Warn("failed to set workload PID", "workload", baseName, "error", err)
	}
	return nil
}

func (d *DefaultManager) resetForegroundSupervisorPID(baseName string) {
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cleanupCancel()
	if err := d.statuses.ResetWorkloadPIDIfMatch(cleanupCtx, baseName, os.Getpid()); err != nil {
		slog.Warn("failed to reset workload PID", "workload", baseName, "error", err)
	}
}

// RunWorkload runs a workload in the foreground with automatic restart on container exit.
func (d *DefaultManager) RunWorkload(ctx context.Context, runConfig *runner.RunConfig) error {
	// Atomically record both `starting` status and this foreground supervisor's
	// PID (plus OS process start timestamp) before image pull or deploy so
	// concurrent `--from-config` imports never observe `starting` paired with
	// 0 or a stale dead PID from a previous run.
	if err := d.setStartingStatusWithPID(ctx, runConfig.BaseName, ""); err != nil {
		// Failure to create the initial state is a fatal error.
		return fmt.Errorf("failed to create workload status: %w", err)
	}
	defer d.resetForegroundSupervisorPID(runConfig.BaseName)

	// Retry loop with exponential backoff for container restarts
	cfg := d.retryConfigOrDefault()
	maxRetries := cfg.maxRetries
	newRunner := d.newRunnerOrDefault()
	retryDelay := cfg.initialDelay

	attempt := 1
	for attempt <= maxRetries {
		if attempt > 1 {
			slog.Info("restart attempt", "attempt", attempt, "maxRetries", maxRetries, "workload", runConfig.BaseName, "delay", retryDelay)
			time.Sleep(retryDelay)

			// Exponential backoff: 5s, 10s, 20s, 40s, 60s (capped)
			retryDelay *= 2
			if retryDelay > cfg.maxBackoff {
				retryDelay = cfg.maxBackoff
			}
		}

		mcpRunner := newRunner(runConfig, d.statuses)
		runStartTime := time.Now()
		err := mcpRunner.Run(ctx)
		runDuration := time.Since(runStartTime)

		if err != nil {
			// Check if this is a "container exited, restart needed" error
			if errors.Is(err, runner.ErrContainerExitedRestartNeeded) {
				slog.Warn("workload exited unexpectedly, restarting",
					"workload", runConfig.BaseName, "attempt", attempt, "maxRetries", maxRetries,
					"runDuration", runDuration)

				// Remove from client config so clients notice the restart
				clientManager, clientErr := client.NewManager(ctx)
				if clientErr == nil {
					slog.Debug("removing from client configurations before restart", "workload", runConfig.BaseName)
					if removeErr := clientManager.RemoveServerFromClients(ctx, runConfig.BaseName, runConfig.Group); removeErr != nil {
						slog.Warn("failed to remove from client config", "error", removeErr)
					}
				}

				// A "stable" run reached at least stableRunThreshold of runtime before
				// failing — long enough that we treat the next attempt as a fresh
				// failure rather than another tick of the current retry sequence.
				stable := runDuration >= cfg.stableRunThreshold

				// Atomically set status to starting and re-record this
				// supervisor's PID (mcpRunner.Run's cleanup defer resets it on
				// exit before the retry backoff).
				statusReason := "Container exited, restarting"
				if stable {
					statusReason = "Container exited after stable run, restarting"
				}
				if statusErr := d.setStartingStatusWithPID(ctx, runConfig.BaseName, statusReason); statusErr != nil {
					slog.Warn("failed to set workload status to starting", "workload", runConfig.BaseName, "error", statusErr)
				}

				// Without this reset of the attempt count, sustained external
				// disruption (Docker daemon flap, host sleep/wake) exhausts the
				// retry budget through repeated short healthy restarts, and the
				// manager gives up on a workload that would have recovered once
				// the disruption ended.
				if stable {
					slog.Debug("resetting retry counter after stable run",
						"workload", runConfig.BaseName, "duration", runDuration)
					attempt = 1
					retryDelay = cfg.initialDelay
					continue
				}

				// If we haven't exhausted retries, continue the loop
				if attempt < maxRetries {
					attempt++
					continue
				}

				// Exhausted all retries
				slog.Error("failed to restart after max attempts, giving up", "workload", runConfig.BaseName, "maxRetries", maxRetries)
				statusErr := d.statuses.SetWorkloadStatus(
					ctx,
					runConfig.BaseName,
					rt.WorkloadStatusError,
					"Failed to restart after container exit",
				)
				if statusErr != nil {
					slog.Warn("failed to set workload status to error", "workload", runConfig.BaseName, "error", statusErr)
				}
				return fmt.Errorf("container restart failed after %d attempts", maxRetries)
			}

			// Some other error - don't retry
			slog.Error("workload failed with error", "workload", runConfig.BaseName, "error", err)
			if statusErr := d.statuses.SetWorkloadStatus(ctx, runConfig.BaseName, rt.WorkloadStatusError, err.Error()); statusErr != nil {
				slog.Warn("Failed to set workload status to error", "workload", runConfig.BaseName, "error", statusErr)
			}
			return err
		}

		// Success - workload completed normally
		return nil
	}

	// Should not reach here, but just in case
	return fmt.Errorf("unexpected end of retry loop for %s", runConfig.BaseName)
}

// validateSecretParameters validates the secret parameters for a workload.
func (d *DefaultManager) validateSecretParameters(ctx context.Context, runConfig *runner.RunConfig) error {
	// If there are run secrets, validate them

	hasRegularSecrets := len(runConfig.Secrets) > 0
	hasRemoteAuthSecret := runConfig.RemoteAuthConfig != nil && runConfig.RemoteAuthConfig.ClientSecret != ""

	if hasRegularSecrets || hasRemoteAuthSecret {
		cfg := d.configProvider.GetConfig()

		providerType, err := cfg.Secrets.GetProviderType()
		if err != nil {
			return fmt.Errorf("error determining secrets provider type: %w", err)
		}

		userProvider, err := secrets.CreateProvider(providerType, secrets.WithUserFacing())
		if err != nil {
			return fmt.Errorf("error instantiating secret manager: %w", err)
		}

		err = runConfig.ValidateSecrets(ctx, userProvider)
		if err != nil {
			return fmt.Errorf("error processing secrets: %w", err)
		}
	}
	return nil
}

// RunWorkloadDetached runs a workload in the background.
func (d *DefaultManager) RunWorkloadDetached(ctx context.Context, runConfig *runner.RunConfig) error {
	// before running, validate the parameters for the workload
	if err := d.validateSecretParameters(ctx, runConfig); err != nil {
		return fmt.Errorf("failed to validate workload parameters: %w", err)
	}

	// Start the detached process via the spawner seam. The spawner owns the
	// commit point: it sets WorkloadStatus to Starting immediately before
	// actually spawning, and rolls it back to Error if the spawn fails. Errors
	// returned here mean the spawn was attempted and failed (or could not be
	// set up); callers should not observe a status change for pre-spawn
	// failures such as os.Executable() returning an error.
	pid, err := d.detachedSpawnerOrDefault()(ctx, runConfig)
	if err != nil {
		return fmt.Errorf("failed to start detached process: %w", err)
	}

	// Write the PID to a file so the stop command can kill the process
	if err := d.statuses.SetWorkloadPID(ctx, runConfig.BaseName, pid); err != nil {
		slog.Warn("failed to set workload PID", "workload", runConfig.BaseName, "error", err)
	}

	slog.Debug("mcp server is running in the background", "pid", pid)

	return nil
}

type oauthPrompt struct {
	name, path, logPath string
	child               *os.Process
	timeout             time.Duration
}

func (d *DefaultManager) newOAuthPrompt(rc *runner.RunConfig, logPath string) oauthPrompt {
	auth := rc.RemoteAuthConfig
	if d.OAuthOutput == nil || rc.RemoteURL == "" || auth == nil || !auth.SkipBrowser ||
		auth.BearerToken != "" || auth.BearerTokenFile != "" {
		return oauthPrompt{}
	}
	file, err := os.CreateTemp("", "thv-oauth-*")
	if err != nil {
		slog.Warn("OAuth prompt unavailable, check workload log", "path", logPath)
		return oauthPrompt{}
	}
	_ = file.Close()
	timeout := 30 * time.Second
	if auth.Timeout > 0 {
		timeout = min(timeout, auth.Timeout)
	}
	return oauthPrompt{name: rc.BaseName, path: file.Name(), logPath: logPath, timeout: timeout}
}

// WaitForOAuthPrompts displays manual login links after all launches and import
// transactions have returned. Cancelling the wait leaves the children running.
func (d *DefaultManager) WaitForOAuthPrompts(ctx context.Context) {
	var group sync.WaitGroup
	start := time.Now()
	for _, p := range d.prompts {
		group.Go(func() {
			defer p.remove()
			defer func() { _ = p.child.Release() }()
			wait, cancel := context.WithDeadline(ctx, start.Add(p.timeout))
			defer cancel()
			url, running := d.readOAuthURL(wait, p)
			if running {
				return // Signed in without a prompt, for example with a cached token.
			}
			d.oauthMu.Lock()
			defer d.oauthMu.Unlock()
			if _, err := networking.ParseHTTPURL(url); err == nil && wait.Err() == nil && !childExited(p.child) {
				_, _ = fmt.Fprintf(d.OAuthOutput, "%s%s\n%s\n", oauth.ManualURLPrompt, url, oauth.WaitingForCallback)
			} else {
				_, _ = fmt.Fprintln(d.OAuthOutput, "Check workload log for OAuth login:", p.logPath)
			}
		})
	}
	group.Wait()
	d.prompts = nil
}

func (d *DefaultManager) readOAuthURL(ctx context.Context, p oauthPrompt) (url string, running bool) {
	for ctx.Err() == nil && !childExited(p.child) {
		data, _ := os.ReadFile(p.path)
		snap, exists, _ := d.WorkloadStatusSnapshot(ctx, p.name)
		if exists && snap.ProcessID == p.child.Pid && snap.Status != rt.WorkloadStatusStarting {
			return "", snap.Status == rt.WorkloadStatusRunning
		}
		if url, complete := strings.CutSuffix(string(data), "\n"); complete {
			return url, false
		}
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	return "", false
}

func (p oauthPrompt) remove() {
	// Windows may refuse deletion while the child is closing its writer.
	for range 10 {
		if err := os.Remove(p.path); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	slog.Warn("Unable to remove OAuth prompt file", "path", p.path)
}

// spawnDetached is the production implementation of detachedProcessSpawner.
// It re-execs the current binary with `start <basename> --foreground` and
// detaches it from the calling process via setsid (Unix) or a detached
// process group (Windows). It also owns the WorkloadStatus transitions:
// Starting is set just before the actual exec, and Error is set if that
// exec fails — failures during pre-exec setup return without any status
// change, matching the original behavior of RunWorkloadDetached.
//
// ctx is intentionally not propagated to exec.Command: the spawned process
// must outlive the parent (that is the point of "detached"), so using
// exec.CommandContext here would kill the child on parent cancellation.
// ctx is still used for status manager calls.
func (d *DefaultManager) spawnDetached(ctx context.Context, runConfig *runner.RunConfig) (int, error) {
	// Get the current executable path
	execPath, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("failed to get executable path: %w", err)
	}

	// Create a log file for the detached process
	logFilePath, err := xdg.DataFile(fmt.Sprintf("toolhive/logs/%s.log", runConfig.BaseName))
	if err != nil {
		return 0, fmt.Errorf("failed to create log file path: %w", err)
	}
	// #nosec G304 - This is safe as baseName is generated by the application
	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		slog.Info("failed to create log file", "error", err)
	} else {
		defer func() {
			if err := logFile.Close(); err != nil {
				slog.Warn("failed to close log file", "error", err)
			}
		}()
		slog.Debug("logging to", "path", logFilePath)
	}

	// Use the start command to start the detached process
	// The config has already been saved to disk, so start can load it
	detachedArgs := []string{"start", runConfig.BaseName, "--foreground"}
	if runConfig.Debug {
		detachedArgs = append(detachedArgs, "--debug")
	}

	// Create a new command
	// #nosec G204 - This is safe as execPath is the path to the current binary
	detachedCmd := exec.Command(execPath, detachedArgs...)

	// Set environment variables for the detached process
	detachedCmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s", process.ToolHiveDetachedEnv, process.ToolHiveDetachedValue))
	if envEntry := d.pinnedRuntimeEnv(runConfig); envEntry != "" {
		detachedCmd.Env = append(detachedCmd.Env, envEntry)
	}

	// If we need the decrypt password, set it as an environment variable in the detached process.
	// NOTE: This breaks the abstraction slightly since this is only relevant for the CLI, but there
	// are checks inside `GetSecretsPassword` to ensure this does not get called in a detached process.
	// This will be addressed in a future re-think of the secrets manager interface.
	if d.needSecretsPassword(runConfig.Secrets) {
		// Get the password but don't store it yet - the detached process will validate
		// and store the password after successful decryption. This prevents caching
		// wrong passwords before validation.
		password, _, err := secrets.GetSecretsPassword("")
		if err != nil {
			return 0, fmt.Errorf("failed to get secrets password: %w", err)
		}
		detachedCmd.Env = append(detachedCmd.Env, fmt.Sprintf("%s=%s", secrets.PasswordEnvVar, password))
	}

	// Redirect stdout and stderr to the log file if it was created successfully
	if logFile != nil {
		detachedCmd.Stdout = logFile
		detachedCmd.Stderr = logFile
	} else {
		// Otherwise, discard the output
		detachedCmd.Stdout = nil
		detachedCmd.Stderr = nil
	}

	// Detach the process from the terminal
	detachedCmd.Stdin = nil
	detachedCmd.SysProcAttr = getSysProcAttr()

	// Commit point: signal Starting only when we are about to actually spawn.
	// Failures above this line return without changing workload status.
	if err := d.statuses.SetWorkloadStatus(ctx, runConfig.BaseName, rt.WorkloadStatusStarting, ""); err != nil {
		// Failure to create the initial state is a fatal error.
		return 0, fmt.Errorf("failed to create workload status: %w", err)
	}

	prompt := d.newOAuthPrompt(runConfig, logFilePath)
	detachedCmd.Env = append(detachedCmd.Env, oauth.PromptFileEnv+"="+prompt.path)
	if err := detachedCmd.Start(); err != nil {
		if statusErr := d.statuses.SetWorkloadStatus(ctx, runConfig.BaseName, rt.WorkloadStatusError, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", runConfig.BaseName, "error", statusErr)
		}
		if prompt.path != "" {
			prompt.remove()
		}
		return 0, err
	}

	if prompt.path != "" {
		prompt.child = detachedCmd.Process
		d.oauthMu.Lock()
		d.prompts = append(d.prompts, prompt)
		d.oauthMu.Unlock()
	}
	return detachedCmd.Process.Pid, nil
}

func (d *DefaultManager) pinnedRuntimeEnv(runConfig *runner.RunConfig) string {
	if runConfig == nil || runConfig.RemoteURL != "" || os.Getenv("TOOLHIVE_RUNTIME") != "" {
		return ""
	}
	pinnedRuntime := strings.TrimSpace(runConfig.ContainerRuntime)
	if pinnedRuntime == "" && runConfig.Deployer != nil {
		pinnedRuntime = rt.Family(runConfig.Deployer)
	}
	if pinnedRuntime == "" {
		// Pre-upgrade local container configs have no container_runtime field
		// and were always created by the Docker family (Docker/Podman/Colima).
		// On non-Kubernetes runtimes, default legacy configs to "docker"
		// rather than silently adopting another runtime.
		if activeFamily := rt.Family(d.runtime); activeFamily != "" && activeFamily != string(rt.TypeKubernetes) {
			pinnedRuntime = string(rt.TypeDocker)
		} else {
			pinnedRuntime = activeFamily
		}
	}
	if pinnedRuntime == "" {
		return ""
	}
	return fmt.Sprintf("TOOLHIVE_RUNTIME=%s", pinnedRuntime)
}

// GetLogs retrieves the logs of a container.
// The lines parameter specifies the maximum number of lines to return from the end of the logs.
// If lines is 0, all logs are returned.
func (d *DefaultManager) GetLogs(ctx context.Context, workloadName string, follow bool, lines int) (string, error) {
	ownership, err := loadSavedWorkloadOwnership(ctx, workloadName)
	if err != nil {
		return "", err
	}
	if ownership != nil && ownership.RemoteURL != "" {
		return "", fmt.Errorf("%w: %s (remote workload has no container logs)", rt.ErrWorkloadNotFound, workloadName)
	}
	if err := d.preflightRuntimeOwnership(ctx, []string{workloadName}); err != nil {
		return "", err
	}

	// Get the logs from the runtime with line limiting
	var logs string
	if exactRT, ok := d.runtime.(rt.ExactContainerRuntime); ok && ownership != nil && ownership.ContainerName != "" {
		logs, err = exactRT.GetContainerLogsByID(ctx, ownership.ContainerName, workloadName, follow, lines)
	} else {
		logs, err = d.runtime.GetWorkloadLogs(ctx, workloadName, follow, lines)
	}
	if err != nil {
		// Propagate the error if the container is not found
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			return "", fmt.Errorf("%w: %s", rt.ErrWorkloadNotFound, workloadName)
		}
		return "", fmt.Errorf("failed to get container logs %s: %w", workloadName, err)
	}

	return logs, nil
}

// GetProxyLogs retrieves proxy logs from the filesystem.
// The lines parameter specifies the maximum number of lines to return from the end of the logs.
// If lines is 0, all logs are returned.
func (*DefaultManager) GetProxyLogs(_ context.Context, workloadName string, lines int) (string, error) {
	// Validate workload name to prevent path traversal attacks
	if err := fileutils.ValidateWorkloadNameForPath(workloadName); err != nil {
		return "", fmt.Errorf("invalid workload name '%s': %w", workloadName, err)
	}

	// Get the proxy log file path
	logFilePath, err := xdg.DataFile(fmt.Sprintf("toolhive/logs/%s.log", workloadName))
	if err != nil {
		return "", fmt.Errorf("failed to get proxy log file path for workload %s: %w", workloadName, err)
	}

	// Clean the file path to prevent path traversal
	cleanLogFilePath := filepath.Clean(logFilePath)

	// Check if the log file exists
	if _, err := os.Stat(cleanLogFilePath); os.IsNotExist(err) {
		return "", fmt.Errorf("proxy logs not found for workload %s", workloadName)
	}

	// If lines is 0, read the entire file
	if lines == 0 {
		content, err := os.ReadFile(cleanLogFilePath)
		if err != nil {
			return "", fmt.Errorf("failed to read proxy log for workload %s: %w", workloadName, err)
		}
		return string(content), nil
	}

	// Read only the last N lines using tail command to avoid loading entire file
	return readLastNLines(cleanLogFilePath, lines)
}

// readLastNLines reads the last N lines from a file efficiently using the tail command.
// This avoids loading the entire file into memory.
// The filePath is already validated and cleaned by the caller using filepath.Clean.
func readLastNLines(filePath string, lines int) (string, error) {
	// Use tail command which efficiently reads from the end of the file
	// #nosec G204 - filePath is validated by caller, lines is an integer parameter
	cmd := exec.Command("tail", "-n", fmt.Sprintf("%d", lines), filePath)
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to read last %d lines: %w", lines, err)
	}
	return string(output), nil
}

// deleteWorkload handles deletion of a single workload
func (d *DefaultManager) deleteWorkload(ctx context.Context, name string) error {
	// Create a child context with a longer timeout
	childCtx, cancel := context.WithTimeout(ctx, AsyncOperationTimeout)
	defer cancel()

	// First, check if this is a remote workload by trying to load its run configuration
	runConfig, err := runner.LoadState(childCtx, name)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return d.deleteContainerWorkloadWithOwnership(childCtx, name, nil, nil)
		}
		ownership, ownErr := loadSavedWorkloadOwnership(childCtx, name)
		if ownErr != nil {
			return ownErr
		}
		if ownership != nil && ownership.RemoteURL != "" {
			slog.Warn("failed to load full saved configuration for remote workload; removing with minimal ownership metadata",
				"workload", name, "error", err)
			return d.deleteRemoteWorkload(childCtx, name, minimalRemoteRunConfig(name, ownership))
		}
		return d.deleteContainerWorkloadWithOwnership(childCtx, name, nil, ownership)
	}

	// If this is a remote workload (has RemoteURL), handle it differently
	if runConfig.RemoteURL != "" {
		return d.deleteRemoteWorkload(childCtx, name, runConfig)
	}

	// This is a container-based workload, use the existing logic
	return d.deleteContainerWorkloadWithOwnership(childCtx, name, runConfig, ownershipFromRunConfig(runConfig))
}

// deleteRemoteWorkload handles deletion of a remote workload
func (d *DefaultManager) deleteRemoteWorkload(ctx context.Context, name string, runConfig *runner.RunConfig) error {
	slog.Debug("removing remote workload", "workload", name)

	// Set status to removing
	if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusRemoving, ""); err != nil {
		slog.Warn("failed to set workload status to removing", "workload", name, "error", err)
		return err
	}

	// Stop proxy if running
	if runConfig.BaseName != "" {
		d.ensureProxyStopped(ctx, name, runConfig.BaseName, runConfig)
	}

	// Clean up associated resources (remote workloads are not auxiliary)
	d.cleanupWorkloadResources(ctx, name, runConfig.BaseName, false)

	// Remove the workload status from the status store
	if err := d.statuses.DeleteWorkloadStatus(ctx, name); err != nil {
		return fmt.Errorf("failed to delete workload status for %s: %v", name, err)
	}

	slog.Debug("remote workload removed", "workload", name)
	return nil
}

type savedWorkloadOwnership struct {
	BaseName         string          `json:"base_name"`
	Name             string          `json:"name"`
	ContainerName    string          `json:"container_name"`
	ContainerRuntime string          `json:"container_runtime"`
	RemoteURL        string          `json:"remote_url"`
	Port             json.RawMessage `json:"port"`
	IsolateNetwork   bool            `json:"isolate_network"`
}

func minimalRemoteRunConfig(name string, ownership *savedWorkloadOwnership) *runner.RunConfig {
	cfg := &runner.RunConfig{
		BaseName:  ownership.canonicalBase(name),
		Name:      ownership.Name,
		RemoteURL: ownership.RemoteURL,
	}
	if len(ownership.Port) > 0 {
		var port int
		if err := json.Unmarshal(ownership.Port, &port); err == nil && port > 0 {
			cfg.Port = port
		}
	}
	return cfg
}

func (o *savedWorkloadOwnership) canonicalBase(fallback string) string {
	if o == nil {
		return fallback
	}
	if o.BaseName != "" {
		return o.BaseName
	}
	if o.Name != "" {
		return o.Name
	}
	return fallback
}

// effectiveContainerRuntime returns the owning runtime family for a saved
// workload configuration. Remote workloads are runtime-independent ("").
// Pre-upgrade local container configurations that predate container_runtime
// were always created by the Docker family (Docker/Podman/Colima), so an empty
// container_runtime on a non-remote saved config defaults to "docker".
func (o *savedWorkloadOwnership) effectiveContainerRuntime() string {
	if o == nil || o.RemoteURL != "" {
		return ""
	}
	if o.ContainerRuntime != "" {
		return o.ContainerRuntime
	}
	return string(rt.TypeDocker)
}

func ownershipFromRunConfig(runConfig *runner.RunConfig) *savedWorkloadOwnership {
	if runConfig == nil {
		return nil
	}
	return &savedWorkloadOwnership{
		BaseName:         strings.TrimSpace(runConfig.BaseName),
		Name:             strings.TrimSpace(runConfig.Name),
		ContainerName:    strings.TrimSpace(runConfig.ContainerName),
		ContainerRuntime: strings.TrimSpace(runConfig.ContainerRuntime),
		RemoteURL:        strings.TrimSpace(runConfig.RemoteURL),
		IsolateNetwork:   runConfig.IsolateNetwork,
	}
}

// loadSavedWorkloadOwnership reads only the ownership fields from a persisted
// RunConfig so runtime and identity guards still work even if unrelated fields
// fail full deserialization. It returns (nil, nil) only when the configuration
// does not exist; I/O and JSON syntax errors fail closed.
func loadSavedWorkloadOwnership(ctx context.Context, name string) (*savedWorkloadOwnership, error) {
	reader, err := state.LoadRunConfigJSON(ctx, name)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read saved configuration for workload %q: %w", name, err)
	}
	defer func() {
		if closeErr := reader.Close(); closeErr != nil {
			slog.Warn("failed to close run configuration reader", "workload", name, "error", closeErr)
		}
	}()

	var configPath string
	if named, ok := reader.(interface{ Name() string }); ok {
		configPath = named.Name()
	}

	var ownership savedWorkloadOwnership
	if err := json.NewDecoder(reader).Decode(&ownership); err != nil {
		if configPath != "" {
			return nil, fmt.Errorf("failed to parse saved configuration metadata for workload %q (%s): %w", name, configPath, err)
		}
		return nil, fmt.Errorf("failed to parse saved configuration metadata for workload %q: %w", name, err)
	}
	ownership.BaseName = strings.TrimSpace(ownership.BaseName)
	ownership.Name = strings.TrimSpace(ownership.Name)
	ownership.ContainerName = strings.TrimSpace(ownership.ContainerName)
	ownership.ContainerRuntime = strings.TrimSpace(ownership.ContainerRuntime)
	ownership.RemoteURL = strings.TrimSpace(ownership.RemoteURL)
	return &ownership, nil
}

// RuntimeFamily returns the canonical runtime family name for this manager's
// active container runtime (for example "docker", "apple", or "kubernetes"), or
// an empty string if the runtime does not declare one.
func (d *DefaultManager) RuntimeFamily() string {
	return rt.Family(d.runtime)
}

// HasAtomicDeployRollback reports whether the manager's active container
// runtime performs deployment-scoped rollback when DeployWorkload fails.
func (d *DefaultManager) HasAtomicDeployRollback() bool {
	rb, ok := d.runtime.(rt.AtomicDeployRollback)
	return ok && rb.HasAtomicDeployRollback()
}

// WorkloadPID returns the tracked supervisor process ID for workloadName, if any.
func (d *DefaultManager) WorkloadPID(ctx context.Context, name string) (int, error) {
	if d.statuses == nil {
		return 0, fmt.Errorf("status manager is not initialized")
	}
	return d.statuses.GetWorkloadPID(ctx, name)
}

// WorkloadPIDWithCreateTime returns the tracked supervisor PID and its recorded
// OS process start timestamp (Unix milliseconds, or 0 if unavailable).
func (d *DefaultManager) WorkloadPIDWithCreateTime(ctx context.Context, name string) (int, int64, error) {
	if d.statuses == nil {
		return 0, 0, fmt.Errorf("status manager is not initialized")
	}
	if provider, ok := d.statuses.(statuses.PIDCreateTimeProvider); ok {
		return provider.GetWorkloadPIDWithCreateTime(ctx, name)
	}
	pid, err := d.statuses.GetWorkloadPID(ctx, name)
	return pid, 0, err
}

// WorkloadStatusSnapshot returns a workload's persisted status and supervisor
// PID identity read atomically under one lock when supported by the status store.
func (d *DefaultManager) WorkloadStatusSnapshot(ctx context.Context, name string) (statuses.StatusSnapshot, bool, error) {
	if d.statuses == nil {
		return statuses.StatusSnapshot{}, false, fmt.Errorf("status manager is not initialized")
	}
	if provider, ok := d.statuses.(statuses.StatusSnapshotProvider); ok {
		return provider.GetWorkloadStatusSnapshot(ctx, name)
	}
	return statuses.StatusSnapshot{}, false, nil
}

func (d *DefaultManager) stopResolvedContainer(ctx context.Context, containerName, expectedBaseName string) error {
	if exactRT, ok := d.runtime.(rt.ExactContainerRuntime); ok && containerName != "" {
		return exactRT.StopContainerByID(ctx, containerName, expectedBaseName)
	}
	return d.runtime.StopWorkload(ctx, containerName)
}

// lookupWorkloadContainer resolves the container for name. When a saved
// ownership record names a concrete container ID and the runtime supports
// ExactContainerRuntime, it inspects that exact container ID directly (passing
// an empty expectedBaseName so an existing conflicting owner is still surfaced
// to verifyCanonicalRuntimeOwnership, while an externally deleted container is
// reported as ErrWorkloadNotFound instead of falling back to another workload
// whose container ID happens to match name).
func (d *DefaultManager) lookupWorkloadContainer(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
) (rt.ContainerInfo, error) {
	if exactRT, ok := d.runtime.(rt.ExactContainerRuntime); ok &&
		ownership != nil && ownership.ContainerName != "" {
		return exactRT.GetContainerInfoByID(ctx, ownership.ContainerName, "")
	}
	return d.runtime.GetWorkloadInfo(ctx, name)
}

// SkippedWorkload describes a workload skipped during a bulk operation because
// it belongs to a different container runtime than the active one, or because
// its saved configuration could not be read or parsed (Err != nil).
type SkippedWorkload struct {
	Name    string
	Runtime string
	Err     error
}

// FilterWorkloadsForActiveRuntime partitions workload names into those
// manageable by manager's active runtime (including remote workloads) and those
// skipped during bulk operations: workloads owned by a different container
// runtime (including pre-upgrade local configs without container_runtime, which
// default to "docker") and workloads whose saved configuration is unreadable or
// corrupt (reported with Err so bulk stop/rm can still process valid workloads
// while single-workload operations continue to fail closed).
func FilterWorkloadsForActiveRuntime(
	ctx context.Context,
	manager Manager,
	names []string,
) (included []string, skipped []SkippedWorkload) {
	provider, ok := manager.(interface{ RuntimeFamily() string })
	if !ok {
		return names, nil
	}
	activeFamily := provider.RuntimeFamily()
	if activeFamily == "" {
		return names, nil
	}
	for _, name := range names {
		ownership, err := loadSavedWorkloadOwnership(ctx, name)
		if err != nil {
			skipped = append(skipped, SkippedWorkload{
				Name: name,
				Err:  err,
			})
			continue
		}
		effectiveRuntime := ownership.effectiveContainerRuntime()
		if ownership == nil || effectiveRuntime == "" || effectiveRuntime == activeFamily {
			included = append(included, name)
			continue
		}
		skipped = append(skipped, SkippedWorkload{
			Name:    name,
			Runtime: effectiveRuntime,
		})
	}
	return included, skipped
}

// SaveRunConfigCoordinated serializes ordinary run-config persistence across
// CLI, API, and TUI callers against any concurrent or crashed --from-config
// import transaction for the same workload name, and prevents a different
// active container runtime from silently overwriting a saved workload owned by
// another runtime (for example, an errored Docker workload under Apple).
func SaveRunConfigCoordinated(ctx context.Context, manager Manager, runConfig *runner.RunConfig) error {
	if runConfig == nil {
		return fmt.Errorf("run configuration is nil")
	}

	activeFamily := resolveActiveRuntimeFamily(manager, runConfig)
	if runConfig.RemoteURL == "" && runConfig.ContainerRuntime == "" && activeFamily != "" {
		runConfig.ContainerRuntime = activeFamily
	}

	if runConfig.BaseName == "" || !importtx.IsPersistentStore() {
		if err := runConfig.SaveState(ctx); err != nil {
			return fmt.Errorf("failed to save run configuration: %w", err)
		}
		return nil
	}

	releaseLock, err := importtx.AcquireLock(ctx, runConfig.BaseName)
	if err != nil {
		return fmt.Errorf("failed to acquire workload lock before saving configuration: %w", err)
	}
	defer releaseLock()

	alreadyRunning := false
	if manager != nil && importtx.HasPendingLocked(runConfig.BaseName) {
		wl, wlErr := manager.GetWorkload(ctx, runConfig.BaseName)
		alreadyRunning = wlErr == nil && wl.Status == rt.WorkloadStatusRunning
	}
	if err := importtx.PrepareLocked(ctx, runConfig.BaseName, alreadyRunning); err != nil {
		return err
	}

	if err := checkSavedOwnershipForSave(ctx, runConfig.BaseName, activeFamily); err != nil {
		return err
	}

	if err := runConfig.SaveState(ctx); err != nil {
		return fmt.Errorf("failed to save run configuration: %w", err)
	}
	return nil
}

func resolveActiveRuntimeFamily(manager Manager, runConfig *runner.RunConfig) string {
	if provider, ok := manager.(interface{ RuntimeFamily() string }); ok {
		if family := strings.TrimSpace(provider.RuntimeFamily()); family != "" {
			return family
		}
	}
	if runConfig != nil {
		if runConfig.Deployer != nil {
			if family := rt.Family(runConfig.Deployer); family != "" {
				return family
			}
		}
		if family := strings.TrimSpace(runConfig.ContainerRuntime); family != "" {
			return family
		}
	}
	return ""
}

func checkSavedOwnershipForSave(ctx context.Context, baseName, activeFamily string) error {
	ownership, err := loadSavedWorkloadOwnership(ctx, baseName)
	if err != nil {
		return err
	}
	if ownership == nil || activeFamily == "" {
		return nil
	}
	effectiveRuntime := ownership.effectiveContainerRuntime()
	if effectiveRuntime == "" || effectiveRuntime == activeFamily {
		return nil
	}
	return httperr.WithCode(
		fmt.Errorf(
			"workload %q is managed by the %q runtime, but the active runtime is %q (re-run with TOOLHIVE_RUNTIME=%s)",
			baseName, effectiveRuntime, activeFamily, effectiveRuntime,
		),
		http.StatusConflict,
	)
}

func (d *DefaultManager) checkOwnershipRuntimeMismatch(name string, ownership *savedWorkloadOwnership) error {
	effectiveRuntime := ownership.effectiveContainerRuntime()
	if effectiveRuntime == "" {
		return nil
	}
	activeFamily := rt.Family(d.runtime)
	if activeFamily == "" || effectiveRuntime == activeFamily {
		return nil
	}
	return httperr.WithCode(
		fmt.Errorf(
			"workload %q is managed by the %q runtime, but the active runtime is %q (re-run with TOOLHIVE_RUNTIME=%s)",
			name, effectiveRuntime, activeFamily, effectiveRuntime,
		),
		http.StatusConflict,
	)
}

func verifyContainerMatchesSavedOwnership(
	name string,
	ownership *savedWorkloadOwnership,
	container *rt.ContainerInfo,
	canonicalBase string,
) error {
	if ownership == nil || container == nil {
		return nil
	}
	expectedBase := ownership.canonicalBase(name)
	if canonicalBase != "" && expectedBase != "" && canonicalBase != expectedBase {
		return httperr.WithCode(
			fmt.Errorf(
				"workload %q conflicts with container %q owned by workload %q",
				name, container.Name, canonicalBase,
			),
			http.StatusConflict,
		)
	}
	if ownership.ContainerName != "" && container.Name != "" && container.Name != ownership.ContainerName {
		return httperr.WithCode(
			fmt.Errorf(
				"workload %q expects container %q, but runtime resolved container %q",
				name, ownership.ContainerName, container.Name,
			),
			http.StatusConflict,
		)
	}
	return nil
}

// verifyCanonicalRuntimeOwnership ensures that neither the requested workload
// name nor the canonical base name carried on container.Labels belongs to a
// workload persisted under a different container runtime, a remote workload,
// or a different canonical workload identity on the same runtime.
func (d *DefaultManager) verifyCanonicalRuntimeOwnership(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
	container *rt.ContainerInfo,
) error {
	if err := d.checkOwnershipRuntimeMismatch(name, ownership); err != nil {
		return err
	}
	if container == nil {
		return nil
	}

	canonicalBase := labels.GetContainerBaseName(container.Labels)
	if ownership != nil {
		if err := verifyContainerMatchesSavedOwnership(name, ownership, container, canonicalBase); err != nil {
			return err
		}
		if canonicalBase == "" || canonicalBase == ownership.canonicalBase(name) {
			return nil
		}
	}

	if canonicalBase == "" {
		return nil
	}
	canonicalOwnership, err := loadSavedWorkloadOwnership(ctx, canonicalBase)
	if err != nil {
		return err
	}
	if canonicalOwnership == nil {
		return nil
	}
	if canonicalOwnership.RemoteURL != "" {
		return httperr.WithCode(
			fmt.Errorf("workload %q is a remote workload and cannot be managed via container %q", canonicalBase, name),
			http.StatusConflict,
		)
	}
	if err := d.checkOwnershipRuntimeMismatch(canonicalBase, canonicalOwnership); err != nil {
		return err
	}
	return verifyContainerMatchesSavedOwnership(canonicalBase, canonicalOwnership, container, canonicalBase)
}

// preflightRuntimeOwnership synchronously verifies runtime and canonical
// identity ownership for every workload name (including container aliases whose
// canonical base name is stored in container labels) before lifecycle
// operations execute or schedule async work.
func (d *DefaultManager) preflightRuntimeOwnership(ctx context.Context, names []string) error {
	if rt.Family(d.runtime) == "" {
		return nil
	}
	for _, name := range names {
		ownership, err := loadSavedWorkloadOwnership(ctx, name)
		if err != nil {
			return err
		}
		if ownership != nil {
			if ownership.RemoteURL != "" {
				continue
			}
			if mismatchErr := d.checkOwnershipRuntimeMismatch(name, ownership); mismatchErr != nil {
				return mismatchErr
			}
			info, infoErr := d.lookupWorkloadContainer(ctx, name, ownership)
			if infoErr != nil {
				continue
			}
			if err := d.verifyCanonicalRuntimeOwnership(ctx, name, ownership, &info); err != nil {
				return err
			}
			continue
		}
		info, infoErr := d.runtime.GetWorkloadInfo(ctx, name)
		if infoErr != nil {
			continue
		}
		if err := d.verifyCanonicalRuntimeOwnership(ctx, name, nil, &info); err != nil {
			return err
		}
	}
	return nil
}

func (d *DefaultManager) cleanupOrphanedRuntimeResources(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
) error {
	if ownership == nil || !ownership.IsolateNetwork {
		return nil
	}
	cleaner, ok := d.runtime.(rt.OrphanCleaner)
	if !ok {
		return nil
	}
	orphanTarget := ownership.ContainerName
	if orphanTarget == "" {
		orphanTarget = name
	}
	workloadBase := ownership.canonicalBase(name)
	if cleanupErr := cleaner.CleanupOrphanedResources(ctx, workloadBase, orphanTarget); cleanupErr != nil {
		if statusErr := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusError, cleanupErr.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", name, "error", statusErr)
		}
		return fmt.Errorf("failed to clean up orphaned runtime resources for %s: %w", name, cleanupErr)
	}
	return nil
}

// deleteContainerWorkload handles deletion of a container-based workload (existing logic).
// runConfig may be nil; when present it lets delete fall back to port-based proxy cleanup
// if the tracked PID is unavailable (e.g. a missing status file).
func (d *DefaultManager) deleteContainerWorkload(ctx context.Context, name string, runConfig *runner.RunConfig) error {
	return d.deleteContainerWorkloadWithOwnership(ctx, name, runConfig, ownershipFromRunConfig(runConfig))
}

func (d *DefaultManager) deleteContainerWorkloadWithOwnership(
	ctx context.Context,
	name string,
	runConfig *runner.RunConfig,
	ownership *savedWorkloadOwnership,
) error {
	if err := d.checkOwnershipRuntimeMismatch(name, ownership); err != nil {
		return err
	}

	// Find and validate the container
	container, err := d.getWorkloadContainerWithOwnership(ctx, name, ownership)
	if err != nil {
		return err
	}

	if err := d.verifyCanonicalRuntimeOwnership(ctx, name, ownership, container); err != nil {
		return err
	}

	// Set status to removing
	if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusRemoving, ""); err != nil {
		slog.Warn("failed to set workload status to removing", "workload", name, "error", err)
	}

	// Determine baseName and isAuxiliary for cleanup (needed even if container doesn't exist)
	var baseName string
	var isAuxiliary bool

	if container != nil {
		containerLabels := container.Labels
		baseName = labels.GetContainerBaseName(containerLabels)
		isAuxiliary = labels.IsAuxiliaryWorkload(containerLabels)

		// Remove the container first
		if err := d.removeContainerByIdentity(ctx, name, container.Name, baseName); err != nil {
			return err
		}
	} else {
		// Container doesn't exist, but we still need to clean up state and any
		// orphaned sidecars/networks left behind when the primary container was
		// externally deleted.
		baseName = ownership.canonicalBase(name)
		isAuxiliary = false
		slog.Debug("container not found for workload, proceeding with orphan and state cleanup", "workload", name)
		if err := d.cleanupOrphanedRuntimeResources(ctx, name, ownership); err != nil {
			return err
		}
	}

	// Stop proxy-runner process AFTER container removal to prevent recreation
	// Skip for auxiliary workloads like inspector that don't use proxy processes
	if !isAuxiliary {
		d.ensureProxyStopped(ctx, name, baseName, runConfig)
	} else {
		slog.Debug("skipping proxy-runner stop for auxiliary workload", "workload", name)
	}

	// Clean up associated resources (must happen even if container doesn't exist)
	d.cleanupWorkloadResources(ctx, name, baseName, isAuxiliary)

	// Remove the workload status from the status store
	if err := d.statuses.DeleteWorkloadStatus(ctx, name); err != nil {
		return fmt.Errorf("failed to delete workload status for %s: %v", name, err)
	}

	return nil
}

// getWorkloadContainer retrieves workload container info with error handling
func (d *DefaultManager) getWorkloadContainer(ctx context.Context, name string) (*rt.ContainerInfo, error) {
	return d.getWorkloadContainerWithOwnership(ctx, name, nil)
}

func (d *DefaultManager) getWorkloadContainerWithOwnership(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
) (*rt.ContainerInfo, error) {
	container, err := d.lookupWorkloadContainer(ctx, name, ownership)
	if err != nil {
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			// Log but don't fail the entire operation for not found containers
			slog.Warn("failed to get workload", "workload", name, "error", err)
			return nil, nil
		}
		if statusErr := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusError, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", name, "error", statusErr)
		}
		return nil, fmt.Errorf("failed to find workload %s: %w", name, err)
	}
	return &container, nil
}

// isSupervisorProcessAlive checks if the supervisor process for a workload is alive
// by checking if a PID exists. If a PID exists, we assume the supervisor is running.
// This is a reasonable assumption because:
// - If the supervisor exits cleanly, it cleans up the PID
// - If killed unexpectedly, the PID remains but stopProcess will handle it gracefully
// - The main issue we're preventing is accumulating zombie supervisors from repeated restarts
func (d *DefaultManager) isSupervisorProcessAlive(ctx context.Context, name string) bool {
	if name == "" {
		return false
	}

	// Try to read the PID - if it exists, assume supervisor is running
	pid, err := d.statuses.GetWorkloadPID(ctx, name)
	if err != nil || pid <= 0 {
		// No valid PID found, supervisor is not running
		return false
	}

	// PID exists, assume supervisor is alive
	return true
}

// stopProcess stops the proxy process associated with the container. It reports
// whether a tracked proxy process was actually stopped: true only when a valid
// PID was found and killed. A false return (no PID recorded, e.g. a missing
// status file, or the kill failed) signals callers to fall back to port-based
// cleanup so an orphaned proxy does not keep holding the workload's port.
func (d *DefaultManager) stopProcess(ctx context.Context, name string) bool {
	if name == "" {
		slog.Warn("could not find base container name in labels")
		return false
	}

	// Try to read the PID (and recorded process start time, when available)
	// and kill the process.
	pid, createTime, err := d.WorkloadPIDWithCreateTime(ctx, name)
	if err != nil {
		slog.Debug("no PID found, proxy may not be running in detached mode", "workload", name)
		return false
	}
	if pid == os.Getpid() {
		slog.Debug("skipping self-termination of current supervisor process", "workload", name, "pid", pid)
		return false
	}
	if pid > 0 && createTime > 0 && !process.MatchesCreateTime(pid, createTime) {
		slog.Warn("recorded workload PID no longer matches original supervisor process; skipping signal and clearing stale PID",
			"workload", name, "pid", pid)
		if resetErr := d.statuses.ResetWorkloadPIDIfMatch(ctx, name, pid); resetErr != nil {
			slog.Warn("failed to reset stale workload PID", "workload", name, "error", resetErr)
		}
		return false
	}

	// PID found, try to kill the process
	slog.Debug("stopping proxy process", "pid", pid)
	stopped := false
	if err := process.KillProcess(pid); err != nil {
		slog.Debug("failed to kill proxy process", "error", err)
	} else {
		slog.Debug("proxy process stopped")
		stopped = true
	}

	// Remove the PID of the terminated process
	if err := d.statuses.ResetWorkloadPID(ctx, name); err != nil {
		slog.Warn("failed to reset workload PID", "workload", name, "error", err)
	}

	return stopped
}

// stopProxyIfNeeded stops the proxy process if the workload has a base name. It
// reports whether a tracked proxy process was stopped (see stopProcess); false
// when there is no base name or no proxy was killed.
func (d *DefaultManager) stopProxyIfNeeded(ctx context.Context, name, baseName string) bool {
	slog.Debug("removing proxy process", "workload", name)
	if baseName == "" {
		return false
	}
	return d.stopProcess(ctx, baseName)
}

// ensureProxyStopped stops the workload's proxy and guarantees its port is freed.
// It first stops the tracked PID (stopProxyIfNeeded); if that does not stop a
// proxy — no PID is recorded (e.g. the status file is missing) or the kill fails
// (e.g. a stale PID whose process is already gone) — it falls back to port-based
// cleanup, which only kills a process verified to be this workload's own proxy.
// runConfig may be nil (no port fallback then). Used by the stop and delete
// paths; the restart path instead frees the port itself, just before the child
// re-binds.
func (d *DefaultManager) ensureProxyStopped(ctx context.Context, name, baseName string, runConfig *runner.RunConfig) {
	if !d.stopProxyIfNeeded(ctx, name, baseName) {
		d.portFreerOrDefault()(ctx, runConfig)
	}
}

// freePortHolderIfNeeded kills the process holding the proxy port if it is in
// use, but only when that process is verified to be this workload's own proxy.
// It serves two callers:
//   - restart, where it frees the port before the child re-binds (preventing
//     "address already in use"), and
//   - stop/delete, as a fallback when PID-based termination is unavailable or
//     fails, so an orphaned proxy does not keep holding the port.
func (*DefaultManager) freePortHolderIfNeeded(ctx context.Context, runConfig *runner.RunConfig) {
	if runConfig == nil || runConfig.Port <= 0 {
		return
	}

	// Without a base name we cannot confirm the port holder is this workload's own
	// proxy — IsToolHiveProxyForWorkload matches any ToolHive proxy when the name
	// is empty — so refuse to kill rather than risk taking down an unrelated
	// workload's proxy that happens to hold the port.
	if runConfig.BaseName == "" {
		return
	}

	if networking.IsAvailable(runConfig.Port) {
		return
	}

	portPID, err := networking.GetProcessOnPort(runConfig.Port)
	if err != nil {
		slog.Warn("failed to get process on port", "port", runConfig.Port, "error", err)
		return
	}
	if portPID <= 0 {
		return
	}

	isWorkloadProxy, err := process.IsToolHiveProxyForWorkload(portPID, runConfig.BaseName)
	if err != nil {
		slog.Debug("could not verify process identity, skipping kill", "port", runConfig.Port, "pid", portPID, "error", err)
		return
	}
	if !isWorkloadProxy {
		slog.Debug("process on port is not this workload's ToolHive proxy, skipping kill",
			"port", runConfig.Port, "pid", portPID, "workload", runConfig.BaseName)
		return
	}

	slog.Debug("killing process holding proxy port", "port", runConfig.Port, "pid", portPID)
	if err := process.KillProcess(portPID); err != nil {
		slog.Warn("failed to kill process holding port", "port", runConfig.Port, "pid", portPID, "error", err)
		return
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := process.WaitForExit(waitCtx, portPID); err != nil {
		slog.Warn("timeout waiting for process to exit", "pid", portPID, "error", err)
	}
}

// removeContainer removes the container from the runtime
func (d *DefaultManager) removeContainer(ctx context.Context, name string) error {
	return d.removeContainerByIdentity(ctx, name, "", "")
}

func (d *DefaultManager) removeContainerByIdentity(ctx context.Context, name, containerID, expectedBaseName string) error {
	slog.Debug("removing container", "workload", name)
	exactRT, hasExactRT := d.runtime.(rt.ExactContainerRuntime)
	var removeErr error
	if hasExactRT && containerID != "" {
		removeErr = exactRT.RemoveContainerByID(ctx, containerID, expectedBaseName)
	} else {
		removeErr = d.runtime.RemoveWorkload(ctx, name)
	}
	if removeErr != nil {
		if statusErr := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusError, removeErr.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", name, "error", statusErr)
		}
		return fmt.Errorf("failed to remove container: %w", removeErr)
	}

	// Wait for the container to actually be removed from the runtime
	// This ensures deletion is complete before we return
	const maxRetries = 30
	const retryDelay = 100 * time.Millisecond
	for range maxRetries {
		removed, err := d.isContainerRemoved(ctx, name, containerID, expectedBaseName)
		if err != nil {
			slog.Warn("error checking container status during removal", "error", err)
			return fmt.Errorf("failed to verify container removal: %w", err)
		}
		if removed {
			slog.Debug("container removed from runtime", "workload", name)
			return nil
		}
		// Container still exists, wait and retry
		select {
		case <-ctx.Done():
			return fmt.Errorf("context cancelled while waiting for container removal: %w", ctx.Err())
		case <-time.After(retryDelay):
			continue
		}
	}

	return fmt.Errorf("timed out waiting for container %s to be removed", name)
}

func (d *DefaultManager) isContainerRemoved(ctx context.Context, name, containerID, expectedBaseName string) (bool, error) {
	if exactRT, ok := d.runtime.(rt.ExactContainerRuntime); ok && containerID != "" {
		_, err := exactRT.GetContainerInfoByID(ctx, containerID, expectedBaseName)
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			return true, nil
		}
		return false, err
	}
	info, err := d.runtime.GetWorkloadInfo(ctx, name)
	if errors.Is(err, rt.ErrWorkloadNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if containerID != "" && info.Name != "" && info.Name != containerID {
		return true, nil
	}
	return false, nil
}

// cleanupWorkloadResources cleans up all resources associated with a workload
func (d *DefaultManager) cleanupWorkloadResources(ctx context.Context, name, baseName string, isAuxiliary bool) {
	if baseName == "" {
		return
	}

	// Clean up temporary permission profile
	if err := d.cleanupTempPermissionProfile(ctx, baseName); err != nil {
		slog.Warn("failed to cleanup temporary permission profile", "error", err)
	}

	// Remove client configurations
	if err := removeClientConfigurations(name, isAuxiliary); err != nil {
		slog.Warn("failed to remove client configurations", "error", err)
	} else {
		slog.Debug("client configurations removed", "workload", name)
	}

	// Delete the saved state last (skip for auxiliary workloads that don't have run configs)
	if !isAuxiliary {
		if err := state.DeleteSavedRunConfig(ctx, baseName); err != nil {
			slog.Warn("failed to delete saved state", "error", err)
		} else {
			slog.Debug("saved state removed", "workload", baseName)
		}
		importtx.RemoveForWorkload(baseName)
	} else {
		slog.Debug("skipping saved state deletion for auxiliary workload", "workload", name)
	}

	slog.Debug("container removed", "workload", name)
}

// DeleteWorkloads deletes the specified workloads by name.
func (d *DefaultManager) DeleteWorkloads(ctx context.Context, names []string) (CompletionFunc, error) {
	// Validate all workload names to prevent path traversal attacks
	for _, name := range names {
		if err := types.ValidateWorkloadName(name); err != nil {
			return nil, fmt.Errorf("invalid workload name '%s': %w", name, err)
		}
	}
	if err := d.preflightRuntimeOwnership(ctx, names); err != nil {
		return nil, err
	}

	group, gctx := errgroup.WithContext(ctx)

	for _, name := range names {
		group.Go(func() error {
			return d.deleteWorkload(gctx, name)
		})
	}

	return group.Wait, nil
}

// RestartWorkloads restarts the specified workloads by name.
func (d *DefaultManager) RestartWorkloads(ctx context.Context, names []string, foreground bool) (CompletionFunc, error) {
	// Validate all workload names to prevent path traversal attacks
	for _, name := range names {
		if err := types.ValidateWorkloadName(name); err != nil {
			return nil, fmt.Errorf("invalid workload name '%s': %w", name, err)
		}
	}
	if err := d.preflightRuntimeOwnership(ctx, names); err != nil {
		return nil, err
	}

	group, gctx := errgroup.WithContext(ctx)

	for _, name := range names {
		group.Go(func() error {
			return d.restartSingleWorkload(gctx, name, foreground)
		})
	}

	return group.Wait, nil
}

// UpdateWorkload updates a workload by stopping, deleting, and recreating it
func (d *DefaultManager) UpdateWorkload(ctx context.Context, workloadName string, newConfig *runner.RunConfig) (CompletionFunc, error) { //nolint:lll
	// Validate workload name
	if err := types.ValidateWorkloadName(workloadName); err != nil {
		return nil, fmt.Errorf("invalid workload name '%s': %w", workloadName, err)
	}
	if err := d.preflightRuntimeOwnership(ctx, []string{workloadName}); err != nil {
		return nil, err
	}

	group, gctx := errgroup.WithContext(ctx)
	group.Go(func() error {
		return d.updateSingleWorkload(gctx, workloadName, newConfig)
	})
	return group.Wait, nil
}

// updateSingleWorkload handles the update logic for a single workload
func (d *DefaultManager) updateSingleWorkload(ctx context.Context, workloadName string, newConfig *runner.RunConfig) error {
	// Create a child context with a longer timeout
	childCtx, cancel := context.WithTimeout(ctx, AsyncOperationTimeout)
	defer cancel()

	slog.Info("starting update for workload", "workload", workloadName)

	// Stop the existing workload
	if err := d.stopSingleWorkload(childCtx, workloadName); err != nil {
		return fmt.Errorf("failed to stop workload: %w", err)
	}
	slog.Debug("stopped workload", "workload", workloadName)

	// Delete the existing workload
	if err := d.deleteWorkload(childCtx, workloadName); err != nil {
		return fmt.Errorf("failed to delete workload: %w", err)
	}
	slog.Debug("deleted workload", "workload", workloadName)

	// Save the new workload configuration state
	if newConfig.RemoteURL == "" && newConfig.ContainerRuntime == "" {
		newConfig.ContainerRuntime = rt.Family(d.runtime)
	}
	if err := newConfig.SaveState(childCtx); err != nil {
		slog.Error("failed to save workload config", "error", err)
		return fmt.Errorf("failed to save workload config: %w", err)
	}

	// Step 3: Start the new workload
	// TODO: This currently just handles detached processes and wouldn't work for
	// foreground CLI executions. Should be refactored to support both modes.
	if err := d.RunWorkloadDetached(childCtx, newConfig); err != nil {
		return fmt.Errorf("failed to start new workload: %w", err)
	}

	slog.Debug("completed update for workload", "workload", workloadName)
	return nil
}

// restartSingleWorkload handles the restart logic for a single workload
func (d *DefaultManager) restartSingleWorkload(ctx context.Context, name string, foreground bool) error {

	// First, try to load the run configuration to check if it's a remote workload
	runConfig, err := runner.LoadState(ctx, name)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return d.restartContainerWorkloadWithOwnership(ctx, name, nil, foreground)
		}
		ownership, ownErr := loadSavedWorkloadOwnership(ctx, name)
		if ownErr != nil {
			return ownErr
		}
		if ownership != nil && ownership.RemoteURL != "" {
			return fmt.Errorf("failed to load saved configuration for remote workload %q: %w", name, err)
		}
		if mismatchErr := d.checkOwnershipRuntimeMismatch(name, ownership); mismatchErr != nil {
			return mismatchErr
		}
		return d.restartContainerWorkloadWithOwnership(ctx, name, ownership, foreground)
	}

	// Check policy gates before restarting — the loaded RunConfig carries the same
	// fields (RegistryAPIURL, RegistryURL, RemoteURL) that the gate evaluates on create.
	if err := runner.EagerCheckCreateServer(ctx, runConfig); err != nil {
		if statusErr := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusPolicyStopped, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to policy_stopped", "workload", name, "error", statusErr)
		}
		return fmt.Errorf("server restart blocked by policy: %w", err)
	}

	// Check if this is a remote workload
	if runConfig.RemoteURL != "" {
		return d.restartRemoteWorkload(ctx, name, runConfig, foreground)
	}

	// This is a container-based workload
	ownership := ownershipFromRunConfig(runConfig)
	if err := d.checkOwnershipRuntimeMismatch(name, ownership); err != nil {
		return err
	}
	return d.restartContainerWorkloadWithOwnership(ctx, name, ownership, foreground)
}

// restartRemoteWorkload handles restarting a remote workload
// It blocks until the context is cancelled or there is already a supervisor process running.
func (d *DefaultManager) restartRemoteWorkload(
	ctx context.Context,
	name string,
	runConfig *runner.RunConfig,
	foreground bool,
) error {
	mcpRunner, err := d.maybeSetupRemoteWorkload(ctx, name, runConfig)
	if err != nil {
		return fmt.Errorf("failed to setup remote workload: %w", err)
	}

	if mcpRunner == nil {
		return nil
	}

	return d.startWorkload(ctx, name, mcpRunner, foreground)
}

// maybeSetupRemoteWorkload performs startup steps for a remote workload before it is run.
// It checks workload status, runs cleanup when needed (all states except Starting),
// loads the runner config from state, and sets status to Starting.
// Returns (nil, nil) if the workload is already running and supervised.
func (d *DefaultManager) maybeSetupRemoteWorkload(
	ctx context.Context,
	name string,
	runConfig *runner.RunConfig,
) (*runner.Runner, error) {
	ctx, cancel := context.WithTimeout(ctx, AsyncOperationTimeout)
	defer cancel()

	// Get workload status using the status manager
	workload, err := d.statuses.GetWorkload(ctx, name)
	if err != nil && !errors.Is(err, rt.ErrWorkloadNotFound) {
		return nil, err
	}

	// If workload is already running, check if the supervisor process is healthy
	if err == nil && workload.Status == rt.WorkloadStatusRunning {
		if d.isSupervisorProcessAlive(ctx, runConfig.BaseName) {
			slog.Debug("remote workload is already running", "workload", name)
			return nil, nil
		}
		slog.Debug("remote workload is running but supervisor is dead, cleaning up before restart", "workload", name)
	}

	// Run cleanup (Stopping → stop proxy → remove client configs → Stopped) for all
	// known workload states except Starting. Skip when workload not found (first-time start)
	// or status is Starting (parent set this before spawning the child process).
	needsCleanup := err == nil && workload.Status != rt.WorkloadStatusStarting
	if needsCleanup {
		if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStopping, ""); err != nil {
			slog.Debug("failed to set workload status to stopping", "workload", name, "error", err)
		}
		d.stopProxyIfNeeded(ctx, name, runConfig.BaseName)
		if err := removeClientConfigurations(name, false); err != nil {
			slog.Warn("failed to remove client configurations", "error", err)
		}
		if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStopped, ""); err != nil {
			slog.Debug("failed to set workload status to stopped", "workload", name, "error", err)
		}
	}

	// Load runner configuration from state
	mcpRunner, err := d.loadRunnerFromState(ctx, runConfig.BaseName)
	if err != nil {
		return nil, fmt.Errorf("failed to load state for %s: %w", runConfig.BaseName, err)
	}

	// Set status to starting
	if err := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusStarting, ""); err != nil {
		slog.Warn("Failed to set workload status to starting", "workload", name, "error", err)
	}

	// Ensure port is free before spawning. Kill the process holding the port if bound.
	// This prevents "address already in use" when the new child tries to bind.
	d.portFreerOrDefault()(ctx, mcpRunner.Config)

	slog.Debug("loaded configuration from state", "workload", runConfig.BaseName)
	return mcpRunner, nil
}

// restartContainerWorkload handles restarting a container-based workload.
// It blocks until the context is cancelled or there is already a supervisor process running.
func (d *DefaultManager) restartContainerWorkload(ctx context.Context, name string, foreground bool) error {
	return d.restartContainerWorkloadWithOwnership(ctx, name, nil, foreground)
}

func (d *DefaultManager) restartContainerWorkloadWithOwnership(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
	foreground bool,
) error {
	workloadName, mcpRunner, err := d.maybeSetupContainerWorkload(ctx, name, ownership)
	if err != nil {
		return fmt.Errorf("failed to setup container workload: %w", err)
	}

	if mcpRunner == nil {
		return nil
	}

	return d.startWorkload(ctx, workloadName, mcpRunner, foreground)
}

// maybeSetupContainerWorkload is the startup steps for a container-based workload.
// A runner may not be returned if the workload is already running and supervised.
//
//nolint:gocyclo // Complexity is justified - handles multiple restart scenarios and edge cases
func (d *DefaultManager) maybeSetupContainerWorkload(
	ctx context.Context,
	name string,
	ownership *savedWorkloadOwnership,
) (string, *runner.Runner, error) {
	ctx, cancel := context.WithTimeout(ctx, AsyncOperationTimeout)
	defer cancel()
	// Get container info to resolve partial names and extract proper workload name
	var containerName string
	var workloadName string

	if ownership == nil {
		if loaded, loadErr := loadSavedWorkloadOwnership(ctx, name); loadErr == nil {
			ownership = loaded
		}
	}
	container, err := d.lookupWorkloadContainer(ctx, name, ownership)
	if err == nil {
		if ownershipErr := d.verifyCanonicalRuntimeOwnership(ctx, name, ownership, &container); ownershipErr != nil {
			return "", nil, ownershipErr
		}
		// If we found the container, use its actual container name for runtime operations
		containerName = container.Name
		// Extract the workload name (base name) from container labels for status operations
		workloadName = labels.GetContainerBaseName(container.Labels)
		if workloadName == "" {
			// Fallback to the provided name if base name is not available
			workloadName = name
		}
	} else {
		// If container not found, use the provided name as both container and workload name
		containerName = name
		workloadName = name
	}

	// Get workload status using the status manager
	workload, err := d.statuses.GetWorkload(ctx, name)
	if err != nil && !errors.Is(err, rt.ErrWorkloadNotFound) {
		return "", nil, err
	}

	// Check if workload is running and healthy (including supervisor process)
	if err == nil && workload.Status == rt.WorkloadStatusRunning {
		// Check if the supervisor process is actually alive
		supervisorAlive := d.isSupervisorProcessAlive(ctx, workloadName)

		if supervisorAlive {
			// Workload is running and healthy - preserve old behavior (no-op)
			slog.Debug("workload is already running", "workload", workloadName)
			return "", nil, nil
		}

		// Supervisor is dead/missing - we need to clean up and restart to fix the damaged state
		slog.Debug("workload is running but supervisor is dead, cleaning up before restart", "workload", workloadName)
	}

	// Check if we need to stop the workload before restarting
	// This happens when: 1) container is running, or 2) inconsistent state
	shouldStop := false
	if err == nil && workload.Status == rt.WorkloadStatusRunning {
		// Workload status shows running (and supervisor is dead, otherwise we would have returned above)
		shouldStop = true
	} else if container.IsRunning() {
		// Container is running but status is not running (inconsistent state)
		shouldStop = true
	}

	// If we need to stop, do it now (including cleanup of any remaining supervisor process)
	if shouldStop {
		slog.Debug("stopping workload before restart", "workload", workloadName)

		// Set status to stopping
		if err := d.statuses.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStopping, ""); err != nil {
			slog.Debug("Failed to set workload status to stopping", "workload", workloadName, "error", err)
		}

		// Stop the supervisor process (proxy) if it exists (may already be dead)
		// This ensures we clean up any orphaned supervisor processes
		if !labels.IsAuxiliaryWorkload(container.Labels) {
			d.stopProcess(ctx, workloadName)
		}

		// Now stop the container if it's running
		if container.IsRunning() {
			if err := d.stopResolvedContainer(ctx, containerName, workloadName); err != nil {
				if statusErr := d.statuses.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusError, err.Error()); statusErr != nil {
					slog.Warn("Failed to set workload status to error", "workload", workloadName, "error", statusErr)
				}
				return "", nil, fmt.Errorf("failed to stop container %s: %w", containerName, err)
			}
			slog.Debug("workload stopped", "workload", workloadName)
		}

		// Clean up client configurations
		if err := removeClientConfigurations(workloadName, labels.IsAuxiliaryWorkload(container.Labels)); err != nil {
			slog.Warn("failed to remove client configurations", "error", err)
		}

		// Set status to stopped after cleanup is complete
		if err := d.statuses.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStopped, ""); err != nil {
			slog.Debug("Failed to set workload status to stopped", "workload", workloadName, "error", err)
		}
	}

	// Load runner configuration from state
	mcpRunner, err := d.loadRunnerFromState(ctx, workloadName)
	if err != nil {
		return "", nil, fmt.Errorf("failed to load state for %s: %w", workloadName, err)
	}

	// Check policy gates before restarting. This covers the case where the caller
	// could not load state via the original name but we resolved the canonical name
	// from container labels above, so the check must happen here.
	if err := runner.EagerCheckCreateServer(ctx, mcpRunner.Config); err != nil {
		if statusErr := d.statuses.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusPolicyStopped, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to policy_stopped", "workload", workloadName, "error", statusErr)
		}
		return "", nil, fmt.Errorf("server restart blocked by policy: %w", err)
	}

	// Set workload status to starting - use the workload name for status operations
	if err := d.statuses.SetWorkloadStatus(ctx, workloadName, rt.WorkloadStatusStarting, ""); err != nil {
		slog.Warn("Failed to set workload status to starting", "workload", workloadName, "error", err)
	}
	slog.Debug("Loaded configuration from state", "workload", workloadName)

	return workloadName, mcpRunner, nil
}

// startWorkload starts the workload in either foreground or background mode
func (d *DefaultManager) startWorkload(ctx context.Context, name string, mcpRunner *runner.Runner, foreground bool) error {
	slog.Debug("starting tooling server", "workload", name)

	var err error
	if foreground {
		err = d.RunWorkload(ctx, mcpRunner.Config)
	} else {
		err = d.RunWorkloadDetached(ctx, mcpRunner.Config)
	}

	if err != nil {
		// If we could not start the workload, set the status to error before
		// returning. Record err itself as the status context: RunWorkload's
		// retry loop has already written the failure reason there, and an
		// empty context here would clobber it — CI debug output then shows a
		// bare status "error" with no way to tell what actually failed.
		if statusErr := d.statuses.SetWorkloadStatus(ctx, name, rt.WorkloadStatusError, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", name, "error", statusErr)
		}
	}
	return err
}

// TODO: Move to dedicated config management interface.
// updateClientConfigurations updates client configuration files with the MCP server URL
func removeClientConfigurations(containerName string, isAuxiliary bool) error {
	// Get the workload's group by loading its run config
	runConfig, err := runner.LoadState(context.Background(), containerName)
	var group string
	if err != nil {
		// Only warn for non-auxiliary workloads since auxiliary workloads don't have run configs
		if !isAuxiliary {
			slog.Warn("failed to load run config, will use backward compatible behavior", "workload", containerName, "error", err)
		}
		// Continue with empty group (backward compatibility)
	} else {
		group = runConfig.Group
	}

	clientManager, err := client.NewManager(context.Background())
	if err != nil {
		slog.Warn("failed to create client manager, skipping client config removal", "workload", containerName, "error", err)
		return nil
	}

	return clientManager.RemoveServerFromClients(context.Background(), containerName, group)
}

// loadRunnerFromState attempts to load a Runner from the state store
func (d *DefaultManager) loadRunnerFromState(ctx context.Context, baseName string) (*runner.Runner, error) {
	// Load the run config from the state store
	runConfig, err := runner.LoadState(ctx, baseName)
	if err != nil {
		return nil, err
	}

	if runConfig.RemoteURL != "" {
		// For remote workloads, we don't need a deployer
		runConfig.Deployer = nil
	} else {
		// Update the runtime in the loaded configuration
		runConfig.Deployer = d.runtime
	}

	// Create a new runner with the loaded configuration
	return runner.NewRunner(runConfig, d.statuses), nil
}

func (d *DefaultManager) needSecretsPassword(secretOptions []string) bool {
	// If the user did not ask for any secrets, then don't attempt to instantiate
	// the secrets manager.
	if len(secretOptions) == 0 {
		return false
	}
	// Ignore err - if the flag is not set, it's not needed.
	providerType, _ := d.configProvider.GetConfig().Secrets.GetProviderType()
	return providerType == secrets.EncryptedType
}

// cleanupTempPermissionProfile cleans up temporary permission profile files for a given base name
func (*DefaultManager) cleanupTempPermissionProfile(ctx context.Context, baseName string) error {
	// Try to load the saved configuration to get the permission profile path
	runConfig, err := runner.LoadState(ctx, baseName)
	if err != nil {
		// If we can't load the state, there's nothing to clean up
		slog.Debug("could not load state, skipping permission profile cleanup", "workload", baseName, "error", err)
		return nil
	}

	// Clean up the temporary permission profile if it exists
	if runConfig.PermissionProfileNameOrPath != "" {
		if err := runner.CleanupTempPermissionProfile(runConfig.PermissionProfileNameOrPath); err != nil {
			return fmt.Errorf("failed to cleanup temporary permission profile: %w", err)
		}
	}

	return nil
}

// stopSingleContainerWorkload stops a single container workload. runConfig may
// be nil; when present it lets stop fall back to port-based proxy cleanup if the
// tracked PID is unavailable (e.g. a missing status file).
func (d *DefaultManager) stopSingleContainerWorkload(
	ctx context.Context, workload *rt.ContainerInfo, runConfig *runner.RunConfig,
) error {
	childCtx, cancel := context.WithTimeout(context.Background(), AsyncOperationTimeout)
	defer cancel()

	name := labels.GetContainerBaseName(workload.Labels)
	// Stop the proxy process (skip for auxiliary workloads like inspector)
	if labels.IsAuxiliaryWorkload(workload.Labels) {
		slog.Debug("skipping proxy stop for auxiliary workload", "workload", name)
	} else {
		d.ensureProxyStopped(ctx, name, name, runConfig)
		// A stop during an import is not a failed import: keep the imported
		// config and settle the journal here, because the detached child cannot
		// when it is terminated without running its signal handler (Windows).
		importtx.RemoveForWorkload(name)
	}

	slog.Debug("stopping containers", "workload", name)
	// Stop the container
	if err := d.stopResolvedContainer(childCtx, workload.Name, name); err != nil {
		if statusErr := d.statuses.SetWorkloadStatus(childCtx, name, rt.WorkloadStatusError, err.Error()); statusErr != nil {
			slog.Warn("Failed to set workload status to error", "workload", name, "error", statusErr)
		}
		return fmt.Errorf("failed to stop container: %w", err)
	}

	if err := removeClientConfigurations(name, labels.IsAuxiliaryWorkload(workload.Labels)); err != nil {
		slog.Warn("failed to remove client configurations", "error", err)
	} else {
		slog.Debug("client configurations removed", "workload", name)
	}

	if err := d.statuses.SetWorkloadStatus(childCtx, name, rt.WorkloadStatusStopped, ""); err != nil {
		slog.Warn("Failed to set workload status to stopped", "workload", name, "error", err)
	}
	slog.Debug("Stopped workload", "workload", name)
	return nil
}

// MoveToGroup moves the specified workloads from one group to another by updating their runconfig.
func (d *DefaultManager) MoveToGroup(ctx context.Context, workloadNames []string, groupFrom string, groupTo string) error {
	for _, workloadName := range workloadNames {
		if err := d.moveSingleWorkloadToGroup(ctx, workloadName, groupFrom, groupTo); err != nil {
			return err
		}
	}

	return nil
}

func (d *DefaultManager) moveSingleWorkloadToGroup(
	ctx context.Context,
	workloadName string,
	groupFrom string,
	groupTo string,
) error {
	// Validate workload name
	if err := types.ValidateWorkloadName(workloadName); err != nil {
		return fmt.Errorf("invalid workload name %s: %w", workloadName, err)
	}

	// Coordinate the read-modify-write with any pending --from-config import
	// transaction so a concurrent group move cannot read an uncommitted imported
	// configuration and rewrite it with a different digest.
	if importtx.IsPersistentStore() {
		releaseLock, err := importtx.AcquireLock(ctx, workloadName)
		if err != nil {
			return fmt.Errorf("failed to acquire workload lock for %s: %w", workloadName, err)
		}
		defer releaseLock()

		alreadyRunning := false
		if d != nil && d.statuses != nil {
			if wl, wlErr := d.statuses.GetWorkload(ctx, workloadName); wlErr == nil {
				alreadyRunning = wl.Status == rt.WorkloadStatusRunning
			}
		}
		if err := importtx.CheckNoPendingLocked(workloadName, alreadyRunning); err != nil {
			return err
		}
	}

	// Load the runner state to check and update the configuration
	runnerConfig, err := runner.LoadState(ctx, workloadName)
	if err != nil {
		return fmt.Errorf("failed to load runner state for workload %s: %w", workloadName, err)
	}

	// Check if the workload is actually in the specified group
	if runnerConfig.Group != groupFrom {
		slog.Debug("workload is not in group, skipping",
			"workload", workloadName, "expectedGroup", groupFrom, "currentGroup", runnerConfig.Group)
		return nil
	}

	// Move the workload to the target group
	runnerConfig.Group = groupTo

	// Save the updated configuration
	if err = runnerConfig.SaveState(ctx); err != nil {
		return fmt.Errorf("failed to save updated configuration for workload %s: %w", workloadName, err)
	}

	return nil
}

// ListWorkloadsInGroup returns all workload names that belong to the specified group
func (d *DefaultManager) ListWorkloadsInGroup(ctx context.Context, groupName string) ([]string, error) {
	workloads, err := d.ListWorkloads(ctx, true) // listAll=true to include stopped workloads
	if err != nil {
		return nil, fmt.Errorf("failed to list workloads: %w", err)
	}

	// Filter workloads that belong to the specified group
	var groupWorkloads []string
	for _, workload := range workloads {
		if workload.Group == groupName {
			groupWorkloads = append(groupWorkloads, workload.Name)
		}
	}

	return groupWorkloads, nil
}

// ListWorkloadsUsingSecret returns all workload names that use the specified secret.
// It iterates through all saved RunConfigs and checks their Secrets field.
func (*DefaultManager) ListWorkloadsUsingSecret(ctx context.Context, secretName string) ([]string, error) {
	// Create a state store to access run configurations
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	if err != nil {
		return nil, fmt.Errorf("failed to create state store: %w", err)
	}

	// List all configurations
	configNames, err := store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list configurations: %w", err)
	}

	var workloadsUsingSecret []string

	for _, name := range configNames {
		// Load the run configuration
		runConfig, err := runner.LoadState(ctx, name)
		if err != nil {
			// Skip configs we can't load - they may be corrupted or from an older version
			slog.Debug("failed to load state", "workload", name, "error", err)
			continue
		}

		// Check if any secret in this config matches the target secret
		for _, secretParam := range runConfig.Secrets {
			parsed, err := secrets.ParseSecretParameter(secretParam)
			if err != nil {
				// Skip malformed secret parameters
				continue
			}
			if parsed.Name == secretName {
				// Use the workload name from the config
				workloadName := runConfig.Name
				if workloadName == "" {
					workloadName = name
				}
				workloadsUsingSecret = append(workloadsUsingSecret, workloadName)
				break // No need to check other secrets in this config
			}
		}
	}

	return workloadsUsingSecret, nil
}

// loadListerRunConfig keeps the migrations `runner.LoadState` applies.
func loadListerRunConfig(ctx context.Context, name string) (lister.RunConfig, error) {
	runConfig, err := runner.LoadState(ctx, name)
	if err != nil {
		return lister.RunConfig{}, err
	}
	return lister.RunConfig{
		RemoteURL:       runConfig.RemoteURL,
		Transport:       runConfig.Transport,
		ProxyMode:       runConfig.ProxyMode,
		Port:            runConfig.Port,
		Group:           runConfig.Group,
		ContainerLabels: runConfig.ContainerLabels,
	}, nil
}
