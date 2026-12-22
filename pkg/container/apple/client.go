// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adrg/xdg"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/images"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/lockfile"
	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	defaultPollInterval      = 100 * time.Millisecond
	defaultPollTimeout       = 10 * time.Second
	rollbackTimeout          = 15 * time.Second
	sidecarStopTimeout       = 15 * time.Second
	stopTimeoutSeconds       = 30
	attachedCloseGracePeriod = 200 * time.Millisecond
	abortStopTimeoutSeconds  = 5
	deployLockRetryDelay     = 25 * time.Millisecond
	deployLockTimeout        = 5 * time.Minute
)

// Client implements runtime.Runtime and runtime.HostGatewayResolver using
// Apple's macOS native `container` CLI (apple/container 1.0+).
type Client struct {
	runner             CommandRunner
	imageManager       images.ImageManager
	cliVersion         cliVersion
	hostInterfaceAddrs func() ([]netip.Addr, error)
	pollInterval       time.Duration
	pollTimeout        time.Duration
	deployLockDir      string
	hostOnlyWarnOnce   sync.Once
}

// Compile-time assertions that Client implements the expected runtime interfaces.
var (
	_ runtime.Runtime               = (*Client)(nil)
	_ runtime.HostGatewayResolver   = (*Client)(nil)
	_ runtime.OrphanCleaner         = (*Client)(nil)
	_ runtime.AtomicDeployRollback  = (*Client)(nil)
	_ runtime.ExactContainerRuntime = (*Client)(nil)
	_ runtime.Typer                 = (*Client)(nil)
)

// NewClient verifies that the Apple container runtime is available on this host
// and returns a new Client instance.
func NewClient(ctx context.Context) (*Client, error) {
	runner := execCommandRunner{}
	ver, err := checkAvailabilityWithVersion(ctx, runner, goruntime.GOOS, goruntime.GOARCH)
	if err != nil {
		return nil, err
	}
	client := newClientWithDependencies(runner, newImageManagerWithRunner(runner))
	client.cliVersion = ver
	return client, nil
}

// RuntimeType returns runtime.TypeApple.
func (*Client) RuntimeType() runtime.Type {
	return runtime.TypeApple
}

// HasAtomicDeployRollback reports that Client.DeployWorkload rolls back every
// resource it created on failure using deployment-scoped ownership checks.
func (*Client) HasAtomicDeployRollback() bool {
	return true
}

// HostGateway returns the vmnet gateway IP that containers can use to reach
// services listening on the macOS host.
func (client *Client) HostGateway(ctx context.Context) (string, error) {
	return client.resolveHostGateway(ctx)
}

// DeployWorkload creates and starts a workload. A stdio workload with
// AttachStdio set (the default when options is nil) is only created, ready for
// two-phase attachment in AttachToWorkload; every other workload is started.
// An existing container with the same name is replaced only when it carries
// the ToolHive label.
func (client *Client) DeployWorkload(
	ctx context.Context,
	image, name string,
	command []string,
	envVars, labels map[string]string,
	permissionProfile *permissions.Profile,
	transportType string,
	options *runtime.DeployWorkloadOptions,
	isolateNetwork bool,
) (int, error) {
	deployEnvVars, deployLabels, deployID, err := prepareDeployMetadata(name, transportType, envVars, labels, options)
	if err != nil {
		return 0, err
	}

	permConfig, attachStdio, effectiveIsolation, err := resolveDeploySettings(
		permissionProfile, transportType, options, isolateNetwork,
	)
	if err != nil {
		return 0, err
	}

	var isolationPreflight *isolationPreflightConfig
	if effectiveIsolation {
		isolationPreflight, err = client.preflightNetworkIsolation(ctx, transportType, options)
		if err != nil {
			return 0, err
		}
	}

	resolvedPortBindings, hostPort, err := resolveDirectPortBindings(effectiveIsolation, options, deployLabels)
	if err != nil {
		return 0, err
	}

	lb.AddNetworkIsolationLabel(deployLabels, effectiveIsolation)
	deployLabels[deployIDLabel] = deployID

	// Serialize same-name deployments across processes (and goroutines) so
	// concurrent launches cannot interleave proxy replacement or rollback.
	releaseDeployLock, err := client.acquireWorkloadLock(ctx, name)
	if err != nil {
		return 0, fmt.Errorf("failed to acquire deployment lock for %q: %w", name, err)
	}
	defer releaseDeployLock()

	return client.deployWorkloadLocked(
		ctx, image, name, command, deployEnvVars, deployLabels, deployID,
		permissionProfile, transportType, options,
		permConfig, attachStdio, effectiveIsolation, isolationPreflight, resolvedPortBindings, hostPort,
	)
}

func (client *Client) deployWorkloadLocked(
	ctx context.Context,
	image, name string,
	command []string,
	deployEnvVars, deployLabels map[string]string,
	deployID string,
	permissionProfile *permissions.Profile,
	transportType string,
	options *runtime.DeployWorkloadOptions,
	permConfig *runtime.PermissionConfig,
	attachStdio, effectiveIsolation bool,
	isolationPreflight *isolationPreflightConfig,
	resolvedPortBindings map[string][]runtime.PortBinding,
	hostPort int,
) (int, error) {
	priorFound, priorDeployID, err := client.deleteContainerIfPresent(ctx, name, deployLabels, effectiveIsolation)
	if err != nil {
		return 0, fmt.Errorf("failed to clean up existing container %q: %w", name, err)
	}

	rollback := &deployRollback{client: client, workloadName: name, deployID: deployID}
	committed := false
	defer func() {
		if !committed {
			rollback.execute(ctx)
		}
	}()

	var isolation *isolatedNetworkSetup
	internalNet := ""
	if effectiveIsolation {
		isolation, err = client.prepareNetworkIsolation(
			ctx, name, permissionProfile, options,
			isolationPreflight, priorFound, priorDeployID, rollback,
		)
		if err != nil {
			return 0, err
		}
		deployEnvVars = netproxy.AddEgressEnvVars(deployEnvVars, isolation.egressIP)
		internalNet = isolation.internalNet
	}

	// Record the name before launching: a create/run cancelled mid-flight can
	// still leave the container behind, and rollback ignores missing ones.
	rollback.mcpName = name
	if err := client.launchMCPContainer(
		ctx, name, image, command, deployEnvVars, deployLabels,
		attachStdio, permConfig, internalNet, resolvedPortBindings, effectiveIsolation,
	); err != nil {
		return 0, err
	}

	if transportType == "stdio" {
		committed = true
		return 0, nil
	}

	if isolation != nil {
		hostPort, err = client.finalizeIsolatedIngress(ctx, name, isolation, options, rollback)
		if err != nil {
			return 0, err
		}
	}

	committed = true
	return hostPort, nil
}

// ListWorkloads returns all non-auxiliary ToolHive containers managed by Apple container.
func (client *Client) ListWorkloads(ctx context.Context) ([]runtime.ContainerInfo, error) {
	containers, err := client.listContainers(ctx)
	if err != nil {
		return nil, err
	}

	result := make([]runtime.ContainerInfo, 0, len(containers))
	for _, cont := range containers {
		if !isToolHiveWorkloadContainer(cont) {
			continue
		}
		result = append(result, toContainerInfo(cont))
	}

	return result, nil
}

// errWorkloadOwnershipChanged signals that a container ID resolved before
// acquiring its lock was replaced by a different container before the lock was
// granted. Callers must leave the new container and its sidecars untouched.
var errWorkloadOwnershipChanged = errors.New("workload container ownership changed while acquiring lock")

// resolveAndLockWorkload resolves workloadName to its concrete ToolHive
// container, acquires the per-container lock for that exact container ID, and
// re-verifies ownership under the lock via exact-ID inspection. Each acquired
// lock is scoped to its own local variable so cancellation or lock errors can
// never invoke a nil release function or double-release.
func (client *Client) resolveAndLockWorkload(
	ctx context.Context,
	workloadName string,
) (appleContainerJSON, string, func(), error) {
	firstRelease, err := client.acquireWorkloadLock(ctx, workloadName)
	if err != nil {
		return appleContainerJSON{}, workloadName, nil, err
	}

	cont, inspectErr := client.inspectWorkloadByName(ctx, workloadName)
	if inspectErr != nil {
		return appleContainerJSON{}, workloadName, firstRelease, inspectErr
	}

	resolved := cont.containerID()
	if resolved == "" || resolved == workloadName {
		return cont, workloadName, firstRelease, nil
	}

	expectedBase := lb.GetContainerBaseName(cont.Configuration.Labels)
	// Release the alias lock before acquiring the concrete container ID lock
	// so concurrent operations cannot deadlock on opposite lock orders.
	firstRelease()

	secondRelease, err := client.acquireWorkloadLock(ctx, resolved)
	if err != nil {
		return appleContainerJSON{}, resolved, nil, err
	}

	rechecked, recheckErr := client.inspectContainer(ctx, resolved)
	if errors.Is(recheckErr, runtime.ErrContainerNotFound) {
		return appleContainerJSON{}, resolved, secondRelease, runtime.ErrWorkloadNotFound
	}
	if recheckErr != nil {
		secondRelease()
		return appleContainerJSON{}, resolved, nil, recheckErr
	}
	if !isToolHiveWorkloadContainer(rechecked) {
		secondRelease()
		return appleContainerJSON{}, resolved, nil, errWorkloadOwnershipChanged
	}
	recheckedBase := lb.GetContainerBaseName(rechecked.Configuration.Labels)
	if expectedBase != "" && recheckedBase != expectedBase {
		secondRelease()
		return appleContainerJSON{}, resolved, nil, errWorkloadOwnershipChanged
	}
	return rechecked, resolved, secondRelease, nil
}

// StopWorkload gracefully stops a workload and any associated proxy sidecars.
// Stopping a missing or already-stopped workload succeeds idempotently.
func (client *Client) StopWorkload(ctx context.Context, workloadName string) error {
	cont, containerName, releaseLock, err := client.resolveAndLockWorkload(ctx, workloadName)
	if releaseLock != nil {
		defer releaseLock()
	}
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) || errors.Is(err, errWorkloadOwnershipChanged) {
			return nil
		}
		return runtime.NewContainerError(err, containerName, fmt.Sprintf("failed to inspect workload before stop: %v", err))
	}

	info := toContainerInfo(cont)
	return client.stopLockedContainer(ctx, containerName, info)
}

// StopContainerByID stops containerID directly under its per-container lock
// after verifying via exact-ID inspection that it is a ToolHive workload
// container matching expectedBaseName (when non-empty).
func (client *Client) StopContainerByID(ctx context.Context, containerID, expectedBaseName string) error {
	releaseLock, err := client.acquireWorkloadLock(ctx, containerID)
	if err != nil {
		return runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to acquire workload lock: %v", err))
	}
	defer releaseLock()

	cont, err := client.inspectContainer(ctx, containerID)
	if errors.Is(err, runtime.ErrContainerNotFound) {
		return nil
	}
	if err != nil {
		return runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to inspect workload before stop: %v", err))
	}
	if !isToolHiveWorkloadContainer(cont) {
		return nil
	}
	if expectedBaseName != "" && containerCanonicalBaseName(cont) != expectedBaseName {
		return nil
	}
	return client.stopLockedContainer(ctx, containerID, toContainerInfo(cont))
}

func (client *Client) stopLockedContainer(ctx context.Context, containerName string, info runtime.ContainerInfo) error {
	var primaryErr error
	if info.State == runtime.WorkloadStatusRunning || info.State == runtime.WorkloadStatusStarting {
		if _, stopErr := client.runner.Run(
			ctx, containerBinary, "stop", "--time", strconv.Itoa(stopTimeoutSeconds), "--", containerName,
		); stopErr != nil && !isNotFoundError(stopErr) {
			primaryErr = runtime.NewContainerError(stopErr, containerName, fmt.Sprintf("failed to stop workload: %v", stopErr))
		}
	}

	if lb.HasNetworkIsolation(info.Labels) {
		sidecarCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sidecarStopTimeout)
		defer cancel()
		client.stopProxyContainers(sidecarCtx, containerName)
	}

	return primaryErr
}

// RemoveWorkload removes a workload, its proxy containers, their temp config
// directories, and any isolated internal network. Only containers carrying the
// ToolHive label are deleted. When the workload container is already gone, any
// orphaned ToolHive proxy containers and internal network are still cleaned up.
func (client *Client) RemoveWorkload(ctx context.Context, workloadName string) error {
	cont, containerName, releaseLock, inspectErr := client.resolveAndLockWorkload(ctx, workloadName)
	if releaseLock != nil {
		defer releaseLock()
	}

	var containerLabels map[string]string
	switch {
	case errors.Is(inspectErr, errWorkloadOwnershipChanged):
		// Container ID is now owned by a different workload; leave it and its
		// isolation resources completely untouched.
		return nil
	case errors.Is(inspectErr, runtime.ErrWorkloadNotFound):
		// Nothing to delete under this name: it is either gone or not a
		// ToolHive workload, and deleting by raw name would hit the latter.
	case inspectErr != nil:
		return runtime.NewContainerError(inspectErr, containerName,
			fmt.Sprintf("failed to inspect workload before removal: %v", inspectErr))
	default:
		containerLabels = cont.Configuration.Labels

		_, delErr := client.runner.Run(ctx, containerBinary, "delete", "--force", "--", containerName)
		if delErr != nil && !isNotFoundError(delErr) {
			return runtime.NewContainerError(delErr, containerName, fmt.Sprintf("failed to remove workload: %v", delErr))
		}
	}

	if containerLabels == nil || lb.HasNetworkIsolation(containerLabels) {
		if cleanupErr := client.removeOwnedIsolationResources(ctx, containerName); cleanupErr != nil {
			return runtime.NewContainerError(cleanupErr, containerName,
				fmt.Sprintf("failed to clean up isolation resources for workload: %v", cleanupErr))
		}
	}

	return nil
}

// RemoveContainerByID removes containerID directly under its per-container lock
// after verifying via exact-ID inspection that it is a ToolHive workload
// container matching expectedBaseName (when non-empty).
func (client *Client) RemoveContainerByID(ctx context.Context, containerID, expectedBaseName string) error {
	releaseLock, err := client.acquireWorkloadLock(ctx, containerID)
	if err != nil {
		return runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to acquire workload lock: %v", err))
	}
	defer releaseLock()

	cont, inspectErr := client.inspectContainer(ctx, containerID)
	if errors.Is(inspectErr, runtime.ErrContainerNotFound) {
		if cleanupErr := client.removeOwnedIsolationResources(ctx, containerID); cleanupErr != nil {
			return runtime.NewContainerError(cleanupErr, containerID,
				fmt.Sprintf("failed to clean up isolation resources for workload: %v", cleanupErr))
		}
		return nil
	}
	if inspectErr != nil {
		return runtime.NewContainerError(inspectErr, containerID,
			fmt.Sprintf("failed to inspect workload before removal: %v", inspectErr))
	}
	if !isToolHiveWorkloadContainer(cont) {
		return nil
	}
	if expectedBaseName != "" && containerCanonicalBaseName(cont) != expectedBaseName {
		return nil
	}

	_, delErr := client.runner.Run(ctx, containerBinary, "delete", "--force", "--", containerID)
	if delErr != nil && !isNotFoundError(delErr) {
		return runtime.NewContainerError(delErr, containerID, fmt.Sprintf("failed to remove workload: %v", delErr))
	}

	if lb.HasNetworkIsolation(cont.Configuration.Labels) {
		if cleanupErr := client.removeOwnedIsolationResources(ctx, containerID); cleanupErr != nil {
			return runtime.NewContainerError(cleanupErr, containerID,
				fmt.Sprintf("failed to clean up isolation resources for workload: %v", cleanupErr))
		}
	}
	return nil
}

// CleanupOrphanedResources removes verified owned proxy sidecars, their temp
// config directories, and the verified owned internal network for containerName
// without ever deleting any primary workload container. It acquires the
// per-container lock so it cannot race an active deployment. If a primary
// container with ID containerName exists under the lock:
//   - when it belongs to workloadName (e.g. a concurrent deployment finished
//     creating the primary), an error is returned so callers do not discard
//     saved state behind a running workload;
//   - when it belongs to a different workload (or non-ToolHive container),
//     cleanup is skipped cleanly so the occupying container's resources remain
//     untouched.
func (client *Client) CleanupOrphanedResources(ctx context.Context, workloadName, containerName string) error {
	releaseLock, err := client.acquireWorkloadLock(ctx, containerName)
	if err != nil {
		return runtime.NewContainerError(err, containerName,
			fmt.Sprintf("failed to acquire workload lock before orphan cleanup: %v", err))
	}
	defer releaseLock()

	cont, inspectErr := client.inspectContainer(ctx, containerName)
	if inspectErr == nil {
		occupyingBase := lb.GetContainerBaseName(cont.Configuration.Labels)
		if occupyingBase == "" {
			occupyingBase = cont.containerID()
		}
		if isToolHiveWorkloadContainer(cont) && workloadName != "" && occupyingBase == workloadName {
			return runtime.NewContainerError(
				fmt.Errorf(
					"primary container %q for workload %q is present (concurrent deployment completed); retry removal",
					containerName, workloadName,
				),
				containerName,
				"primary container appeared during orphan cleanup",
			)
		}
		slog.Warn("skipping orphan cleanup: primary container ID is occupied", "container", containerName)
		return nil
	}
	if !errors.Is(inspectErr, runtime.ErrContainerNotFound) {
		return runtime.NewContainerError(inspectErr, containerName,
			fmt.Sprintf("failed to verify primary container absence before orphan cleanup: %v", inspectErr))
	}

	if err := client.removeOwnedIsolationResources(ctx, containerName); err != nil {
		return runtime.NewContainerError(err, containerName,
			fmt.Sprintf("failed to clean up orphaned isolation resources: %v", err))
	}
	return nil
}

// GetWorkloadLogs retrieves or streams logs from the primary container of a workload.
func (client *Client) GetWorkloadLogs(ctx context.Context, workloadName string, follow bool, lines int) (string, error) {
	if follow && lines > 0 {
		return "", runtime.NewContainerError(
			fmt.Errorf("cannot use both follow and line limit"),
			workloadName,
			"follow mode streams logs indefinitely, which conflicts with line limiting",
		)
	}

	cont, err := client.inspectWorkloadByName(ctx, workloadName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return "", err
		}
		return "", runtime.NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	containerName := cont.containerID()
	if containerName == "" {
		containerName = workloadName
	}

	return client.getContainerLogs(ctx, containerName, follow, lines)
}

// GetContainerLogsByID retrieves or streams logs from containerID directly
// after verifying via exact-ID inspection that it is a ToolHive container
// matching expectedBaseName (when non-empty).
func (client *Client) GetContainerLogsByID(
	ctx context.Context,
	containerID, expectedBaseName string,
	follow bool,
	lines int,
) (string, error) {
	if follow && lines > 0 {
		return "", runtime.NewContainerError(
			fmt.Errorf("cannot use both follow and line limit"),
			containerID,
			"follow mode streams logs indefinitely, which conflicts with line limiting",
		)
	}

	if _, err := client.inspectExactWorkloadContainer(ctx, containerID, expectedBaseName); err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return "", err
		}
		return "", runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	return client.getContainerLogs(ctx, containerID, follow, lines)
}

func (client *Client) getContainerLogs(ctx context.Context, containerName string, follow bool, lines int) (string, error) {
	args := []string{"logs"}
	if follow {
		args = append(args, "--follow")
	}
	if lines > 0 {
		args = append(args, "-n", strconv.Itoa(lines))
	}
	args = append(args, "--", containerName)

	if follow {
		err := client.runner.RunStreaming(ctx, os.Stdout, os.Stderr, containerBinary, args...)
		// Cancelling ctx (for example Ctrl-C) kills the CLI, which surfaces as
		// "signal: killed" rather than context.Canceled; both mean a clean stop.
		// A deadline is not a user stop, so it is still reported.
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(ctx.Err(), context.Canceled) {
			return "", runtime.NewContainerError(err, containerName, fmt.Sprintf("failed to follow workload logs: %v", err))
		}
		return "", nil
	}

	out, err := client.runner.Run(ctx, containerBinary, args...)
	if err != nil {
		return "", runtime.NewContainerError(err, containerName, fmt.Sprintf("failed to get workload logs: %v", err))
	}
	return string(out), nil
}

// IsWorkloadRunning reports whether the named workload container is currently running.
func (client *Client) IsWorkloadRunning(ctx context.Context, workloadName string) (bool, error) {
	cont, err := client.inspectWorkloadByName(ctx, workloadName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return false, err
		}
		return false, runtime.NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}
	return appleToDomainStatus(cont.Status) == runtime.WorkloadStatusRunning, nil
}

// IsContainerRunningByID reports whether containerID is currently running after
// verifying via exact-ID inspection that it is a ToolHive workload container
// matching expectedBaseName (when non-empty).
func (client *Client) IsContainerRunningByID(ctx context.Context, containerID, expectedBaseName string) (bool, error) {
	cont, err := client.inspectExactWorkloadContainer(ctx, containerID, expectedBaseName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return false, err
		}
		return false, runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to inspect workload: %v", err))
	}
	return appleToDomainStatus(cont.Status) == runtime.WorkloadStatusRunning, nil
}

// GetWorkloadInfo returns metadata and status for the named workload container.
func (client *Client) GetWorkloadInfo(ctx context.Context, workloadName string) (runtime.ContainerInfo, error) {
	cont, err := client.inspectWorkloadByName(ctx, workloadName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return runtime.ContainerInfo{}, err
		}
		return runtime.ContainerInfo{}, runtime.NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}
	return toContainerInfo(cont), nil
}

// GetContainerInfoByID returns metadata and status for containerID directly
// after verifying via exact-ID inspection that it is a ToolHive workload
// container matching expectedBaseName (when non-empty).
func (client *Client) GetContainerInfoByID(
	ctx context.Context,
	containerID, expectedBaseName string,
) (runtime.ContainerInfo, error) {
	cont, err := client.inspectExactWorkloadContainer(ctx, containerID, expectedBaseName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return runtime.ContainerInfo{}, err
		}
		return runtime.ContainerInfo{}, runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to inspect workload: %v", err))
	}
	return toContainerInfo(cont), nil
}

// AttachToWorkload starts a previously created stdio container with attached
// stdin and stdout streams (`container start -a -i <name>`).
// Re-attaching to an already-running Apple container is unsupported and returns
// runtime.ErrReattachNotSupported.
func (client *Client) AttachToWorkload(ctx context.Context, workloadName string) (io.WriteCloser, io.ReadCloser, error) {
	cont, err := client.inspectWorkloadByName(ctx, workloadName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return nil, nil, err
		}
		return nil, nil, runtime.NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	containerName := cont.containerID()
	if containerName == "" {
		containerName = workloadName
	}

	return client.attachContainer(ctx, cont, containerName)
}

// AttachToContainerByID attaches to containerID directly after verifying via
// exact-ID inspection that it is a ToolHive workload container matching
// expectedBaseName (when non-empty).
func (client *Client) AttachToContainerByID(
	ctx context.Context,
	containerID, expectedBaseName string,
) (io.WriteCloser, io.ReadCloser, error) {
	cont, err := client.inspectExactWorkloadContainer(ctx, containerID, expectedBaseName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return nil, nil, err
		}
		return nil, nil, runtime.NewContainerError(err, containerID, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	return client.attachContainer(ctx, cont, containerID)
}

func (client *Client) attachContainer(
	ctx context.Context,
	cont appleContainerJSON,
	containerName string,
) (io.WriteCloser, io.ReadCloser, error) {
	if appleToDomainStatus(cont.Status) == runtime.WorkloadStatusRunning {
		return nil, nil, runtime.NewContainerError(
			runtime.ErrReattachNotSupported,
			containerName,
			"Apple container does not support re-attaching stdio to an already running container",
		)
	}

	prevStartedAt := cont.StartedAt
	proc, err := client.runner.StartAttached(context.WithoutCancel(ctx), containerBinary, "start", "-a", "-i", "--", containerName)
	if err != nil {
		return nil, nil, runtime.NewContainerError(err, containerName, fmt.Sprintf("failed to start attached container: %v", err))
	}

	stderr := proc.Stderr()
	stderrDone := make(chan struct{})
	stderrTail := &stderrTailBuffer{}
	go drainStderrWithTail(stderr, containerName, stderrDone, stderrTail)

	var exitCh <-chan struct{}
	if notifier, ok := proc.(attachedProcessExitNotifier); ok {
		exitCh = notifier.Done()
	}

	if err := client.waitForContainerRunning(ctx, containerName, prevStartedAt, exitCh, stderrDone, stderrTail); err != nil {
		client.abortAttachedStart(ctx, proc, stderr, stderrDone, containerName)
		return nil, nil, runtime.NewContainerError(err, containerName, "container failed to enter running state after attach")
	}

	wrappedStdout := newAttachedReadCloser(proc, stderr, stderrDone)

	return proc.Stdin(), wrappedStdout, nil
}

func (client *Client) inspectExactWorkloadContainer(
	ctx context.Context,
	containerID, expectedBaseName string,
) (appleContainerJSON, error) {
	cont, err := client.inspectContainer(ctx, containerID)
	if errors.Is(err, runtime.ErrContainerNotFound) {
		return appleContainerJSON{}, runtime.NewContainerError(runtime.ErrWorkloadNotFound, containerID, "no containers found")
	}
	if err != nil {
		return appleContainerJSON{}, err
	}
	if !isToolHiveWorkloadContainer(cont) {
		return appleContainerJSON{}, runtime.NewContainerError(
			runtime.ErrWorkloadNotFound, containerID, "container is not managed by ToolHive",
		)
	}
	if expectedBaseName != "" && containerCanonicalBaseName(cont) != expectedBaseName {
		return appleContainerJSON{}, runtime.NewContainerError(
			runtime.ErrWorkloadNotFound, containerID, "container belongs to a different workload",
		)
	}
	return cont, nil
}

func containerCanonicalBaseName(cont appleContainerJSON) string {
	if base := lb.GetContainerBaseName(cont.Configuration.Labels); base != "" {
		return base
	}
	return cont.containerID()
}

// IsRunning verifies that the Apple container daemon is responsive.
func (client *Client) IsRunning(ctx context.Context) error {
	if _, err := client.runner.Run(ctx, containerBinary, "system", "status"); err != nil {
		return fmt.Errorf("apple container daemon is not running: %w", err)
	}
	return nil
}

// abortAttachedStart tears down a `container start -a -i` process whose
// container never reached the running state. Killing the CLI does not stop a
// VM that finished booting late, so the container is also stopped. Every wait
// is bounded so a child holding the stderr pipe open cannot hang the caller.
func (client *Client) abortAttachedStart(
	ctx context.Context,
	proc AttachedProcess,
	stderr io.Closer,
	stderrDone <-chan struct{},
	containerName string,
) {
	_ = proc.Kill()
	_ = proc.Stdin().Close()
	_ = proc.Stdout().Close()
	waitForStderrDrain(stderr, stderrDone, attachedCloseGracePeriod)
	_ = proc.Wait()

	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	if _, err := client.runner.Run(
		stopCtx, containerBinary, "stop", "--time", strconv.Itoa(abortStopTimeoutSeconds), "--", containerName,
	); err != nil && !isNotFoundError(err) {
		slog.Debug("failed to stop container after attach startup failure", "name", containerName, "error", err)
	}
}

// waitForStderrDrain waits up to grace for the stderr drainer to finish. After
// that it closes the stderr pipe, which unblocks the drainer even when a child
// process still holds the write end open.
func waitForStderrDrain(stderr io.Closer, stderrDone <-chan struct{}, grace time.Duration) {
	if stderrDone == nil {
		return
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-stderrDone:
	case <-timer.C:
		if stderr != nil {
			_ = stderr.Close()
		}
		<-stderrDone
	}
}

func newClientWithDependencies(runner CommandRunner, imageManager images.ImageManager) *Client {
	return &Client{
		runner:             runner,
		imageManager:       imageManager,
		hostInterfaceAddrs: netproxy.HostInterfaceAddrs,
		pollInterval:       defaultPollInterval,
		pollTimeout:        defaultPollTimeout,
	}
}

func (client *Client) discoverHostInterfaceAddrs() ([]netip.Addr, error) {
	if client.hostInterfaceAddrs != nil {
		return client.hostInterfaceAddrs()
	}
	return netproxy.HostInterfaceAddrs()
}

func (client *Client) listContainers(ctx context.Context) ([]appleContainerJSON, error) {
	out, err := client.runner.Run(ctx, containerBinary, "list", "--all", "--format", "json")
	if err != nil {
		return nil, runtime.NewContainerError(err, "", fmt.Sprintf("failed to list containers: %v", err))
	}

	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []appleContainerJSON{}, nil
	}

	var containers []appleContainerJSON
	if err := json.Unmarshal(trimmed, &containers); err != nil {
		return nil, runtime.NewContainerError(err, "", fmt.Sprintf("failed to parse container list: %v", err))
	}
	return containers, nil
}

// isToolHiveManaged reports whether ToolHive created the container (workload
// or auxiliary proxy).
func isToolHiveManaged(cont appleContainerJSON) bool {
	return cont.Configuration.Labels[lb.LabelToolHive] == lb.LabelToolHiveValue
}

func isToolHiveWorkloadContainer(cont appleContainerJSON) bool {
	return isToolHiveManaged(cont) &&
		cont.Configuration.Labels[netproxy.AuxiliaryWorkloadLabel] != netproxy.LabelValueTrue
}

// inspectWorkloadByName resolves a ToolHive workload container by its
// toolhive-basename label first (preferring a running container when multiple
// share a base name, matching Docker), then falls back to exact container
// name/ID matching. Returns runtime.ErrWorkloadNotFound when no match exists.
func (client *Client) inspectWorkloadByName(ctx context.Context, workloadName string) (appleContainerJSON, error) {
	containers, err := client.listContainers(ctx)
	if err != nil {
		return appleContainerJSON{}, err
	}

	var firstBaseNameMatch *appleContainerJSON
	var exactNameMatch *appleContainerJSON

	for idx := range containers {
		cont := &containers[idx]
		if !isToolHiveWorkloadContainer(*cont) {
			continue
		}

		if cont.Configuration.Labels[lb.LabelBaseName] == workloadName {
			if appleToDomainStatus(cont.Status) == runtime.WorkloadStatusRunning {
				return *cont, nil
			}
			if firstBaseNameMatch == nil {
				firstBaseNameMatch = cont
			}
		}

		if exactNameMatch == nil && cont.containerID() == workloadName {
			exactNameMatch = cont
		}
	}

	if firstBaseNameMatch != nil {
		return *firstBaseNameMatch, nil
	}
	if exactNameMatch != nil {
		return *exactNameMatch, nil
	}

	return appleContainerJSON{}, runtime.NewContainerError(runtime.ErrWorkloadNotFound, workloadName, "no containers found")
}

func (client *Client) inspectContainer(ctx context.Context, containerName string) (appleContainerJSON, error) {
	out, err := client.runner.Run(ctx, containerBinary, "inspect", "--", containerName)
	if err != nil {
		if isNotFoundError(err) {
			return appleContainerJSON{}, runtime.ErrContainerNotFound
		}
		return appleContainerJSON{}, err
	}

	return parseInspectOutput(out)
}

func (client *Client) acquireWorkloadLock(ctx context.Context, name string) (func(), error) {
	sum := sha256.Sum256([]byte(name))
	lockFileName := fmt.Sprintf("toolhive-apple-deploy-%s.lock", hex.EncodeToString(sum[:16]))

	var lockPath string
	if client.deployLockDir != "" {
		if err := os.MkdirAll(client.deployLockDir, 0o700); err != nil {
			return nil, fmt.Errorf("failed to prepare deploy lock directory: %w", err)
		}
		lockPath = filepath.Join(client.deployLockDir, lockFileName)
	} else {
		var err error
		lockPath, err = xdg.StateFile(filepath.Join("toolhive", "apple-deploy-locks", lockFileName))
		if err != nil {
			return nil, fmt.Errorf("failed to resolve deploy lock path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
			return nil, fmt.Errorf("failed to prepare deploy lock directory: %w", err)
		}
	}

	lockCtx, cancel := context.WithTimeout(ctx, deployLockTimeout)
	defer cancel()

	lock, locked, err := lockfile.AcquireTrackedLock(lockCtx, lockPath, deployLockRetryDelay)
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, fmt.Errorf("timed out waiting for deployment lock on %q", name)
	}
	return func() {
		lockfile.ReleaseTrackedLock(lockPath, lock)
	}, nil
}

func (client *Client) deleteContainerIfPresent(
	ctx context.Context,
	containerName string,
	deployLabels map[string]string,
	targetIsolated bool,
) (bool, string, error) {
	cont, err := client.inspectContainer(ctx, containerName)
	if errors.Is(err, runtime.ErrContainerNotFound) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	if err := validateReplaceableContainer(cont, containerName, deployLabels); err != nil {
		return false, "", err
	}

	priorDeployID := cont.Configuration.Labels[deployIDLabel]

	_, delErr := client.runner.Run(ctx, containerBinary, "delete", "--force", "--", containerName)
	if delErr != nil && !isNotFoundError(delErr) {
		return false, "", delErr
	}

	if lb.HasNetworkIsolation(cont.Configuration.Labels) || targetIsolated {
		if cleanupErr := client.removeOwnedIsolationResources(ctx, containerName); cleanupErr != nil {
			return false, "", fmt.Errorf("failed to clean up prior isolation resources for %q: %w", containerName, cleanupErr)
		}
	}
	return true, priorDeployID, nil
}

func validateReplaceableContainer(
	cont appleContainerJSON,
	containerName string,
	deployLabels map[string]string,
) error {
	if !isToolHiveWorkloadContainer(cont) {
		return fmt.Errorf("container %q exists but is not managed by ToolHive", containerName)
	}

	deployIsAux := lb.IsAuxiliaryWorkload(deployLabels)
	existingIsAux := lb.IsAuxiliaryWorkload(cont.Configuration.Labels)
	if deployIsAux != existingIsAux {
		if deployIsAux {
			return fmt.Errorf(
				"container %q exists as a regular ToolHive workload and cannot be replaced by an auxiliary workload",
				containerName,
			)
		}
		return fmt.Errorf(
			"container %q exists as an auxiliary ToolHive workload and cannot be replaced by a regular workload",
			containerName,
		)
	}

	if deployIsAux {
		deployTransport := lb.GetTransportType(deployLabels)
		existingTransport := lb.GetTransportType(cont.Configuration.Labels)
		if deployTransport != "" && existingTransport != deployTransport {
			return fmt.Errorf(
				"container %q exists as auxiliary workload %q and cannot be replaced by %q",
				containerName, existingTransport, deployTransport,
			)
		}
	} else {
		existingBase := lb.GetContainerBaseName(cont.Configuration.Labels)
		if existingBase == "" {
			existingBase = cont.containerID()
		}
		deployBase := lb.GetContainerBaseName(deployLabels)
		if deployBase == "" {
			deployBase = containerName
		}
		if existingBase != "" && deployBase != "" && existingBase != deployBase {
			return fmt.Errorf(
				"container %q belongs to workload %q and cannot be replaced by workload %q",
				containerName, existingBase, deployBase,
			)
		}
	}

	return nil
}

type attachedProcessExitNotifier interface {
	Done() <-chan struct{}
}

func (client *Client) waitForContainerRunning(
	ctx context.Context,
	containerName string,
	prevStartedAt time.Time,
	exitCh <-chan struct{},
	stderrDone <-chan struct{},
	stderrTail *stderrTailBuffer,
) error {
	pollTimeout := client.pollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultPollTimeout
	}
	pollInterval := client.pollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	seenTransition := false
	deadline := time.Now().Add(pollTimeout)
	for {
		cont, err := client.inspectContainer(ctx, containerName)
		if err == nil {
			ready, stateErr := evaluateStartupState(cont, containerName, prevStartedAt, &seenTransition)
			if stateErr != nil {
				return stateErr
			}
			if ready {
				return nil
			}
		} else if !errors.Is(err, runtime.ErrContainerNotFound) {
			return fmt.Errorf("failed to inspect container %q during startup: %w", containerName, err)
		}

		if exitCh != nil {
			select {
			case <-exitCh:
				return formatEarlyAttachedExitError(containerName, stderrDone, stderrTail)
			default:
			}
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("timed out waiting for container %q to start", containerName)
		}

		waitDur := min(pollInterval, remaining)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-exitCh:
			timer.Stop()
			return formatEarlyAttachedExitError(containerName, stderrDone, stderrTail)
		case <-timer.C:
		}
	}
}

func formatEarlyAttachedExitError(
	containerName string,
	stderrDone <-chan struct{},
	stderrTail *stderrTailBuffer,
) error {
	if stderrDone != nil {
		timer := time.NewTimer(attachedCloseGracePeriod)
		select {
		case <-stderrDone:
		case <-timer.C:
		}
		timer.Stop()
	}
	if stderrTail != nil {
		if output := stderrTail.String(); output != "" {
			return fmt.Errorf("attached process for container %q exited before container started: %s", containerName, output)
		}
	}
	return fmt.Errorf("attached process for container %q exited before container started", containerName)
}

func evaluateStartupState(
	cont appleContainerJSON,
	containerName string,
	prevStartedAt time.Time,
	seenTransition *bool,
) (bool, error) {
	switch appleToDomainStatus(cont.Status) {
	case runtime.WorkloadStatusRunning:
		return true, nil
	case runtime.WorkloadStatusStarting:
		*seenTransition = true
		return false, nil
	case runtime.WorkloadStatusError:
		return false, fmt.Errorf("container %q entered error state (%s)", containerName, cont.Status)
	case runtime.WorkloadStatusStopped:
		exited := strings.EqualFold(strings.TrimSpace(cont.Status), "exited")
		restartedAndStopped := !cont.StartedAt.IsZero() && !cont.StartedAt.Equal(prevStartedAt)
		if exited || *seenTransition || restartedAndStopped {
			return false, fmt.Errorf("container %q exited during startup (%s)", containerName, cont.Status)
		}
		return false, nil
	case runtime.WorkloadStatusStopping,
		runtime.WorkloadStatusUnhealthy,
		runtime.WorkloadStatusRemoving,
		runtime.WorkloadStatusUnknown,
		runtime.WorkloadStatusUnauthenticated,
		runtime.WorkloadStatusAuthRetrying,
		runtime.WorkloadStatusPolicyStopped:
		return false, nil
	}
	return false, nil
}

func (client *Client) launchMCPContainer(
	ctx context.Context,
	name, image string,
	command []string,
	envVars, labels map[string]string,
	attachStdio bool,
	permConfig *runtime.PermissionConfig,
	internalNet string,
	portBindings map[string][]runtime.PortBinding,
	isolateNetwork bool,
) error {
	envFilePath, err := writeEnvFile(envVars)
	if err != nil {
		return fmt.Errorf("failed to prepare environment file for container %q: %w", name, err)
	}
	defer removeEnvFile(envFilePath)

	mcpArgs, err := buildMCPContainerArgs(
		name, image, command, envFilePath, labels,
		attachStdio, permConfig, internalNet, portBindings, isolateNetwork,
		client.cliVersion.supportsTmpfsOptions(),
	)
	if err != nil {
		return fmt.Errorf("failed to build Apple container arguments for %q: %w", name, err)
	}

	_, runErr := client.runner.Run(ctx, containerBinary, mcpArgs...)
	removeEnvFile(envFilePath)
	if runErr != nil {
		return fmt.Errorf("failed to deploy Apple container %q: %w", name, runErr)
	}
	return nil
}

const envFilePrefix = "toolhive-apple-env-"

func buildMCPContainerArgs(
	name string,
	image string,
	command []string,
	envFilePath string,
	labels map[string]string,
	attachStdio bool,
	permConfig *runtime.PermissionConfig,
	internalNet string,
	portBindings map[string][]runtime.PortBinding,
	effectiveIsolation bool,
	supportsTmpfsOptions bool,
) ([]string, error) {
	var args []string
	if attachStdio {
		// Two-phase stdio lifecycle: create the container now and start it
		// attached (`container start -a -i`) in AttachToWorkload.
		args = []string{"create", "-i", "--name", name}
	} else {
		args = []string{"run", "-d", "--name", name}
	}

	if effectiveIsolation {
		args = append(args, "--network", internalNet)
	} else if permConfig != nil && permConfig.NetworkMode != "" && !networking.IsBridgeMode(permConfig.NetworkMode) {
		networkMode := permConfig.NetworkMode
		if strings.EqualFold(networkMode, "none") {
			// The CLI only accepts lowercase "none"; other values name a
			// user network and keep their case.
			networkMode = "none"
		}
		args = append(args, "--network", networkMode)
	}

	var err error
	args, err = appendSecurityArgs(args, permConfig)
	if err != nil {
		return nil, err
	}
	args, err = appendMountArgs(args, permConfig, supportsTmpfsOptions)
	if err != nil {
		return nil, err
	}

	if !effectiveIsolation && len(portBindings) > 0 {
		args = appendSortedPortBindings(args, portBindings)
	}

	if envFilePath != "" {
		args = append(args, "--env-file", envFilePath)
	}
	args = appendSortedLabels(args, labels)
	args = append(args, "--", image)

	if len(command) > 0 {
		args = append(args, command...)
	}

	return args, nil
}

func writeEnvFile(envVars map[string]string) (string, error) {
	if len(envVars) == 0 {
		return "", nil
	}

	keys := slices.Sorted(maps.Keys(envVars))
	var buf bytes.Buffer
	for _, key := range keys {
		if err := validateEnvFileEntry(key, envVars[key]); err != nil {
			return "", err
		}
		buf.WriteString(key)
		buf.WriteByte('=')
		buf.WriteString(envVars[key])
		buf.WriteByte('\n')
	}

	tmpFile, err := os.CreateTemp("", envFilePrefix)
	if err != nil {
		return "", fmt.Errorf("failed to create temporary env file: %w", err)
	}
	filePath := tmpFile.Name()

	cleanup := true
	defer func() {
		if cleanup {
			removeEnvFile(filePath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("failed to set temporary env file permissions: %w", err)
	}
	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("failed to write temporary env file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("failed to close temporary env file: %w", err)
	}

	cleanup = false
	return filePath, nil
}

// reservedInternalLabels are managed exclusively by the Apple runtime for
// sidecar ownership, config cleanup, and deployment-scoped rollback. User-supplied
// labels must not set them.
var reservedInternalLabels = []string{
	netproxy.AuxiliaryWorkloadLabel,
	proxyOwnerLabel,
	proxyRoleLabel,
	proxyConfigDirLabel,
	deployIDLabel,
}

// normalizeAndValidateDeployLabels clones labels, rejects reserved internal
// sidecar/deployment labels (and toolhive-auxiliary unless allowAuxiliary is
// set by a trusted auxiliary deployment), and ensures mandatory ToolHive
// ownership labels are present so created containers are always manageable.
func normalizeAndValidateDeployLabels(
	name, transportType string,
	labels map[string]string,
	allowAuxiliary bool,
) (map[string]string, error) {
	for _, reserved := range reservedInternalLabels {
		if _, present := labels[reserved]; present {
			return nil, fmt.Errorf("label %q is reserved for internal ToolHive runtime management", reserved)
		}
	}
	if !allowAuxiliary {
		if _, present := labels[lb.LabelAuxiliary]; present {
			return nil, fmt.Errorf("label %q is reserved for trusted auxiliary deployments", lb.LabelAuxiliary)
		}
	}

	normalized := cloneStringMap(labels)
	normalized[lb.LabelToolHive] = lb.LabelToolHiveValue
	if normalized[lb.LabelName] == "" {
		normalized[lb.LabelName] = name
	}
	if normalized[lb.LabelBaseName] == "" {
		normalized[lb.LabelBaseName] = name
	}
	if normalized[lb.LabelTransport] == "" && transportType != "" {
		normalized[lb.LabelTransport] = transportType
	}
	return normalized, nil
}

func prepareDeployMetadata(
	name, transportType string,
	envVars, labels map[string]string,
	options *runtime.DeployWorkloadOptions,
) (map[string]string, map[string]string, string, error) {
	if err := validateDeployInputs(name, envVars); err != nil {
		return nil, nil, "", err
	}
	allowAuxiliary := options != nil && options.Auxiliary
	deployLabels, err := normalizeAndValidateDeployLabels(name, transportType, labels, allowAuxiliary)
	if err != nil {
		return nil, nil, "", err
	}
	deployID, err := newDeployID()
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to generate deployment identifier: %w", err)
	}
	return cloneStringMap(envVars), deployLabels, deployID, nil
}

func newDeployID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// validateDeployInputs rejects a workload name apple/container cannot use as a
// container ID and environment variables that cannot be written to --env-file.
func validateDeployInputs(name string, envVars map[string]string) error {
	if len(name) > maxAppleNameLen {
		return fmt.Errorf(
			"workload name %q is %d characters; Apple container names are limited to %d",
			name, len(name), maxAppleNameLen,
		)
	}
	if err := validateEnvVars(envVars); err != nil {
		return fmt.Errorf("failed to prepare environment file for container %q: %w", name, err)
	}
	return nil
}

func validateEnvVars(envVars map[string]string) error {
	for _, key := range slices.Sorted(maps.Keys(envVars)) {
		if err := validateEnvFileEntry(key, envVars[key]); err != nil {
			return err
		}
	}
	return nil
}

// appleEnvFileForbiddenChars contains NUL plus every code point in Swift's
// CharacterSet.newlines (LF, VT, FF, CR, NEL U+0085, LS U+2028, PS U+2029).
// apple/container splits --env-file on Swift's .newlines and fills lines
// without '=' from the host process environment, so allowing any of these
// characters in a key or value can inject variables or leak host secrets.
const appleEnvFileForbiddenChars = "\n\v\f\r\x00\u0085\u2028\u2029"

func validateEnvFileEntry(key, value string) error {
	if key == "" {
		return errors.New("environment variable name cannot be empty")
	}
	if strings.HasPrefix(key, "#") ||
		strings.TrimSpace(key) != key ||
		strings.Contains(key, "=") ||
		strings.ContainsAny(key, appleEnvFileForbiddenChars) {
		return fmt.Errorf("invalid environment variable name %q for Apple container --env-file", key)
	}
	if strings.ContainsAny(value, appleEnvFileForbiddenChars) {
		// Never echo the value in the error because environment variables may contain secrets.
		return fmt.Errorf(
			"environment variable %q contains unsupported line separator or NUL characters for Apple container --env-file",
			key,
		)
	}
	return nil
}

func removeEnvFile(filePath string) {
	if filePath == "" {
		return
	}
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		slog.Debug("failed to remove temporary Apple container env file", "path", filePath, "error", err)
	}
}

func appendSortedLabels(args []string, labels map[string]string) []string {
	if len(labels) == 0 {
		return args
	}
	keys := slices.Sorted(maps.Keys(labels))
	for _, key := range keys {
		args = append(args, "--label", fmt.Sprintf("%s=%s", key, labels[key]))
	}
	return args
}

func appendSortedPortBindings(args []string, portBindings map[string][]runtime.PortBinding) []string {
	keys := slices.Sorted(maps.Keys(portBindings))
	for _, portKey := range keys {
		containerPort, proto := parsePortKey(portKey)
		for _, binding := range portBindings[portKey] {
			var spec string
			if binding.HostIP != "" {
				spec = fmt.Sprintf("%s:%s/%s", net.JoinHostPort(binding.HostIP, binding.HostPort), containerPort, proto)
			} else {
				spec = fmt.Sprintf("%s:%s/%s", binding.HostPort, containerPort, proto)
			}
			args = append(args, "-p", spec)
		}
	}
	return args
}

func parsePortKey(portKey string) (portNum, proto string) {
	parts := strings.SplitN(portKey, "/", 2)
	portNum = parts[0]
	proto = "tcp"
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		proto = strings.ToLower(strings.TrimSpace(parts[1]))
	}
	return portNum, proto
}

func extractTransportPort(options *runtime.DeployWorkloadOptions) (int, error) {
	if options != nil && options.TargetPort > 0 {
		return options.TargetPort, nil
	}
	return extractFirstPort(options)
}

func extractFirstPort(options *runtime.DeployWorkloadOptions) (int, error) {
	if options == nil || len(options.ExposedPorts) == 0 {
		return 0, fmt.Errorf("no exposed ports specified in options.ExposedPorts")
	}
	keys := slices.Sorted(maps.Keys(options.ExposedPorts))
	portStr, _ := parsePortKey(keys[0])
	portInt, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("failed to convert port %s to int: %w", portStr, err)
	}
	return portInt, nil
}

func resolveBindingHostPort(hostPortStr string) (int, string, error) {
	if hostPortStr == "" || hostPortStr == "0" {
		resolved := networking.FindAvailable()
		if resolved == 0 {
			return 0, "", fmt.Errorf("could not find an available port")
		}
		return resolved, strconv.Itoa(resolved), nil
	}
	parsed, err := strconv.Atoi(hostPortStr)
	if err != nil {
		return 0, "", fmt.Errorf("failed to convert host port %s to int: %w", hostPortStr, err)
	}
	return parsed, hostPortStr, nil
}

func generatePortBindings(
	labels map[string]string,
	portBindings map[string][]runtime.PortBinding,
	targetPort int,
) (map[string][]runtime.PortBinding, int, error) {
	// Deep-copy map and binding slices so caller input is never mutated.
	cloned := make(map[string][]runtime.PortBinding, len(portBindings))
	for key, bindings := range portBindings {
		cloned[key] = slices.Clone(bindings)
	}

	keys := slices.Sorted(maps.Keys(cloned))
	if labels[netproxy.AuxiliaryWorkloadLabel] == netproxy.LabelValueTrue {
		for _, key := range keys {
			if len(cloned[key]) == 0 {
				continue
			}
			parsed, _, err := resolveBindingHostPort(cloned[key][0].HostPort)
			if err != nil {
				return nil, 0, err
			}
			return cloned, parsed, nil
		}
		return cloned, 0, nil
	}

	var hostPort, targetHostPort int
	targetPortStr := ""
	if targetPort > 0 {
		targetPortStr = strconv.Itoa(targetPort)
	}

	for _, key := range keys {
		bindings := cloned[key]
		keyPort, _ := parsePortKey(key)
		for idx := range bindings {
			resolved, resolvedStr, err := resolveBindingHostPort(bindings[idx].HostPort)
			if err != nil {
				return nil, 0, err
			}
			bindings[idx].HostPort = resolvedStr
			if hostPort == 0 {
				hostPort = resolved
			}
			if targetPortStr != "" && keyPort == targetPortStr {
				// Prefer the last binding on the target port because pkg/runtime/setup
				// appends the MCP transport binding after any explicit --publish entries.
				targetHostPort = resolved
			}
		}
		cloned[key] = bindings
	}

	if targetHostPort > 0 {
		return cloned, targetHostPort, nil
	}
	return cloned, hostPort, nil
}

func cloneStringMap(source map[string]string) map[string]string {
	if source == nil {
		return make(map[string]string)
	}
	return maps.Clone(source)
}

const maxStderrLineBytes = 4096

type stderrTailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *stderrTailBuffer) AppendLine(line string) {
	if line == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) > 0 {
		b.buf = append(b.buf, '\n')
	}
	b.buf = append(b.buf, line...)
	if len(b.buf) > maxStderrLineBytes {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-maxStderrLineBytes:]...)
	}
}

func (b *stderrTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

func drainStderr(stderr io.ReadCloser, workloadName string, done chan<- struct{}) {
	drainStderrWithTail(stderr, workloadName, done, nil)
}

func drainStderrWithTail(stderr io.ReadCloser, workloadName string, done chan<- struct{}, tail *stderrTailBuffer) {
	defer close(done)
	if stderr == nil {
		return
	}
	defer func() {
		_ = stderr.Close()
	}()

	reader := bufio.NewReaderSize(stderr, maxStderrLineBytes)
	var lineBuf []byte
	truncated := false

	flush := func() {
		trimmed := strings.TrimSpace(string(lineBuf))
		if trimmed != "" {
			slog.Debug("Apple container stderr", "container", workloadName, "output", trimmed, "truncated", truncated)
			if tail != nil {
				tail.AppendLine(trimmed)
			}
		}
		lineBuf = lineBuf[:0]
		truncated = false
	}

	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > 0 && !truncated {
			remaining := maxStderrLineBytes - len(lineBuf)
			if len(chunk) <= remaining {
				lineBuf = append(lineBuf, chunk...)
			} else {
				lineBuf = append(lineBuf, chunk[:remaining]...)
				truncated = true
			}
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			// Keep draining oversized output without growing memory.
			truncated = true
		case err == nil:
			flush()
		default:
			flush()
			return
		}
	}
}

type attachedReadCloser struct {
	proc             AttachedProcess
	stdout           io.ReadCloser
	stdin            io.WriteCloser
	stderr           io.Closer
	stderrDone       <-chan struct{}
	closeGracePeriod time.Duration
	reapOnce         sync.Once
	reapDone         chan struct{}
	reapErr          error
}

func newAttachedReadCloser(
	proc AttachedProcess,
	stderr io.Closer,
	stderrDone <-chan struct{},
) *attachedReadCloser {
	return &attachedReadCloser{
		proc:             proc,
		stdout:           proc.Stdout(),
		stdin:            proc.Stdin(),
		stderr:           stderr,
		stderrDone:       stderrDone,
		closeGracePeriod: attachedCloseGracePeriod,
		reapDone:         make(chan struct{}),
	}
}

func (rc *attachedReadCloser) Read(buf []byte) (int, error) {
	numBytes, err := rc.stdout.Read(buf)
	if errors.Is(err, io.EOF) {
		// All stdout bytes have been consumed; reap the process asynchronously
		// once stderr finishes draining so child processes never become zombies
		// even if the caller does not invoke Close.
		rc.startReap()
	}
	return numBytes, err
}

func (rc *attachedReadCloser) Close() error {
	_ = rc.stdout.Close()
	if rc.stdin != nil {
		_ = rc.stdin.Close()
	}
	rc.startReap()

	select {
	case <-rc.reapDone:
		return rc.reapErr
	default:
	}

	grace := rc.closeGracePeriod
	if grace <= 0 {
		grace = attachedCloseGracePeriod
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-rc.reapDone:
		return rc.reapErr
	case <-timer.C:
		_ = rc.proc.Kill()
		waitForStderrDrain(rc.stderr, rc.stderrDone, grace)
		<-rc.reapDone
		return rc.reapErr
	}
}

func (rc *attachedReadCloser) startReap() {
	rc.reapOnce.Do(func() {
		go func() {
			defer close(rc.reapDone)
			if rc.stderrDone != nil {
				<-rc.stderrDone
			}
			rc.reapErr = rc.proc.Wait()
		}()
	})
}

type deployRollback struct {
	client           *Client
	workloadName     string
	deployID         string
	mcpName          string
	egressName       string
	egressConfigDir  string
	ingressName      string
	ingressConfigDir string
	internalNet      string
}

func (rb *deployRollback) isEmpty() bool {
	return rb.mcpName == "" && rb.egressName == "" && rb.ingressName == "" &&
		rb.internalNet == "" && rb.egressConfigDir == "" && rb.ingressConfigDir == ""
}

func (rb *deployRollback) execute(parentCtx context.Context) {
	if rb.isEmpty() {
		return
	}

	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), rollbackTimeout)
	defer cancel()

	// Names are recorded before their containers are created, so a name may
	// belong to a colliding container or a concurrent winning deployment.
	// Checking ownership and deployID keeps rollback from deleting unrelated
	// containers, sidecars, or another deployment's resources.
	rb.removeContainers(cleanupCtx)

	for _, dir := range []string{rb.ingressConfigDir, rb.egressConfigDir} {
		if dir != "" {
			cleanupProxyConfigDir(dir)
		}
	}
	if rb.internalNet != "" {
		if err := rb.client.deleteInternalNetworkWithDeployID(
			cleanupCtx, rb.workloadName, rb.internalNet, rb.deployID,
		); err != nil && !errors.Is(err, errNotOwnedResource) {
			slog.Debug("rollback failed to delete internal network", "network", rb.internalNet, "error", err)
		}
	}
}

func (rb *deployRollback) removeContainers(cleanupCtx context.Context) {
	if rb.ingressName != "" {
		if err := rb.client.removeManagedProxySidecarWithDeployID(
			cleanupCtx, rb.ingressName, rb.workloadName, proxyRoleIngress, rb.deployID,
		); err != nil && !errors.Is(err, errNotOwnedResource) {
			slog.Warn("rollback failed to remove ingress container", "name", rb.ingressName, "error", err)
		}
	}
	if rb.mcpName != "" {
		if err := rb.client.removeManagedWorkloadContainerForDeploy(
			cleanupCtx, rb.mcpName, rb.deployID,
		); err != nil && !errors.Is(err, errNotOwnedResource) {
			slog.Warn("rollback failed to remove container", "name", rb.mcpName, "error", err)
		}
	}
	if rb.egressName != "" {
		if err := rb.client.removeManagedProxySidecarWithDeployID(
			cleanupCtx, rb.egressName, rb.workloadName, proxyRoleEgress, rb.deployID,
		); err != nil && !errors.Is(err, errNotOwnedResource) {
			slog.Warn("rollback failed to remove egress container", "name", rb.egressName, "error", err)
		}
	}
}

type isolationPreflightConfig struct {
	proxyBackend string
	upstreamPort int
}

type isolatedNetworkSetup struct {
	proxyBackend  string
	proxySpec     netproxy.Spec
	internalNet   string
	egressIP      string
	priorFound    bool
	priorDeployID string
}

func (client *Client) preflightNetworkIsolation(
	ctx context.Context,
	transportType string,
	options *runtime.DeployWorkloadOptions,
) (*isolationPreflightConfig, error) {
	if err := checkMacOSVersionForIsolation(ctx, client.runner); err != nil {
		return nil, err
	}

	proxyBackend, err := netproxy.SelectedBackend()
	if err != nil {
		return nil, err
	}

	var upstreamPort int
	if transportType != "stdio" {
		upstreamPort, err = extractTransportPort(options)
		if err != nil {
			return nil, err
		}
	}

	return &isolationPreflightConfig{
		proxyBackend: proxyBackend,
		upstreamPort: upstreamPort,
	}, nil
}

func (client *Client) prepareNetworkIsolation(
	ctx context.Context,
	name string,
	permissionProfile *permissions.Profile,
	options *runtime.DeployWorkloadOptions,
	preflight *isolationPreflightConfig,
	priorFound bool,
	priorDeployID string,
	rollback *deployRollback,
) (*isolatedNetworkSetup, error) {
	proxyBackend := preflight.proxyBackend
	upstreamPort := preflight.upstreamPort

	internalNet := internalNetworkName(name)
	if err := client.createInternalNetwork(
		ctx, name, internalNet, rollback.deployID, priorFound, priorDeployID, func() {
			rollback.internalNet = internalNet
		},
	); err != nil {
		return nil, err
	}

	client.hostOnlyWarnOnce.Do(func() {
		slog.Warn("Apple container network isolation uses macOS vmnet hostOnly networks: "+
			"direct internet egress and host loopback (127.0.0.1) listeners are blocked, "+
			"but host services listening on any non-loopback address (0.0.0.0, a LAN or VPN IP) "+
			"remain directly reachable from the container without going through the proxy",
			"workload", name)
	})

	// The egress proxy is attached to both networks, so both gateways and the
	// internal network's subnet(s) must be discovered; missing any fails closed.
	gatewayIPs, bridgeSubnets, internalSubnets, err := client.discoverIsolationNetworkInfo(ctx, internalNet)
	if err != nil {
		return nil, fmt.Errorf("failed to discover Apple container network isolation info: %w", err)
	}

	allowDockerGateway := options != nil && options.AllowDockerGateway
	// The host's own interface addresses (LAN, Wi-Fi, VPN, public) are refused
	// alongside the vmnet gateways so a workload cannot reach host services
	// through the egress proxy. With --allow-docker-gateway the gateway set is
	// allowed on any port ahead of the profile, so host interface addresses are
	// omitted and the permission profile decides about them.
	if !allowDockerGateway {
		hostAddrs, hostErr := client.discoverHostInterfaceAddrs()
		if hostErr != nil {
			return nil, fmt.Errorf("failed to discover host interface addresses: %w", hostErr)
		}
		gatewayIPs = append(gatewayIPs, hostAddrs...)
		slices.SortFunc(gatewayIPs, netip.Addr.Compare)
		gatewayIPs = slices.Compact(gatewayIPs)
	}

	var netPerms *permissions.NetworkPermissions
	if permissionProfile != nil {
		netPerms = permissionProfile.Network
	}

	proxySpec := netproxy.Spec{
		WorkloadName:       name,
		Permissions:        netPerms,
		AllowDockerGateway: allowDockerGateway,
		GatewayIPs:         gatewayIPs,
		BridgeSubnets:      bridgeSubnets,
		InternalSubnets:    internalSubnets,
		UpstreamPort:       upstreamPort,
	}
	if proxySpec.AllowsAnyHost(proxyBackend != netproxy.BackendEnvoy) {
		//nolint:gosec // G706: workload name from config
		slog.Warn(networking.AnyHostWarning, "workload", name)
	}

	// Recorded before setup so a run cancelled mid-flight is still rolled back.
	rollback.egressName = egressContainerName(name)
	egressIP, egressConfigDir, err := client.setupEgressProxy(
		ctx, proxyBackend, proxySpec, internalNet, rollback.deployID, priorFound, priorDeployID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to set up egress proxy: %w", err)
	}
	rollback.egressConfigDir = egressConfigDir

	return &isolatedNetworkSetup{
		proxyBackend:  proxyBackend,
		proxySpec:     proxySpec,
		internalNet:   internalNet,
		egressIP:      egressIP,
		priorFound:    priorFound,
		priorDeployID: priorDeployID,
	}, nil
}

func (client *Client) finalizeIsolatedIngress(
	ctx context.Context,
	name string,
	isolation *isolatedNetworkSetup,
	options *runtime.DeployWorkloadOptions,
	rollback *deployRollback,
) (int, error) {
	upstreamIP, err := client.getContainerNetworkIP(ctx, name, isolation.internalNet)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve MCP container IP for ingress: %w", err)
	}
	ingressToken := netproxy.NewIngressToken()
	isolation.proxySpec.UpstreamHost = upstreamIP
	isolation.proxySpec.IngressToken = ingressToken

	// Recorded before setup so a run cancelled mid-flight is still rolled back.
	rollback.ingressName = ingressContainerName(name)
	ingressPort, ingressConfigDir, err := client.setupIngressProxy(
		ctx, isolation.proxyBackend, isolation.proxySpec, isolation.internalNet,
		rollback.deployID, isolation.priorFound, isolation.priorDeployID,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to set up ingress proxy: %w", err)
	}
	rollback.ingressConfigDir = ingressConfigDir
	if options != nil {
		options.IngressToken = ingressToken
	}
	return ingressPort, nil
}

func resolveDirectPortBindings(
	effectiveIsolation bool,
	options *runtime.DeployWorkloadOptions,
	deployLabels map[string]string,
) (map[string][]runtime.PortBinding, int, error) {
	if effectiveIsolation || options == nil || len(options.PortBindings) == 0 {
		return nil, 0, nil
	}
	portBindings, hostPort, err := generatePortBindings(deployLabels, options.PortBindings, options.TargetPort)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to generate port bindings: %w", err)
	}
	return portBindings, hostPort, nil
}

func resolveDeploySettings(
	permissionProfile *permissions.Profile,
	transportType string,
	options *runtime.DeployWorkloadOptions,
	isolateNetwork bool,
) (*runtime.PermissionConfig, bool, bool, error) {
	var ignoreConfig *ignore.Config
	if options != nil {
		// Clear any token left in reused options: only an isolated workload
		// that creates an ingress proxy sets it.
		options.IngressToken = ""
		ignoreConfig = options.IgnoreConfig
	}

	permConfig, err := getPermissionConfigFromProfile(permissionProfile, transportType, ignoreConfig)
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to get permission config: %w", err)
	}
	if err := validateNetworkMode(permConfig.NetworkMode); err != nil {
		return nil, false, false, err
	}
	permConfig.ReadOnlyRootfs = options != nil && options.ReadOnlyRootfs

	// Only stdio workloads use the two-phase create/attach lifecycle; any other
	// transport must be started here because nothing attaches to it later.
	attachStdio := transportType == "stdio" && (options == nil || options.AttachStdio)
	effectiveIsolation := isolateNetwork && networking.IsBridgeMode(permConfig.NetworkMode)
	if isolateNetwork && !effectiveIsolation {
		if strings.EqualFold(permConfig.NetworkMode, "none") {
			slog.Debug(networking.NetworkIsolationNoneRedundantMsg, "network_mode", permConfig.NetworkMode)
		} else {
			slog.Warn(networking.NetworkIsolationHostDroppedMsg, "network_mode", permConfig.NetworkMode)
		}
	}
	return permConfig, attachStdio, effectiveIsolation, nil
}
