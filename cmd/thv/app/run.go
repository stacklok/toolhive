// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	httpval "github.com/stacklok/toolhive-core/validation/http"
	"github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin" // registers runtimes
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/registry"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/workloads"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
	workloaderrors "github.com/stacklok/toolhive/pkg/workloads/types/errors"
)

var runCmd = &cobra.Command{
	Use:   "run [flags] SERVER_OR_IMAGE_OR_PROTOCOL [-- ARGS...]",
	Short: "Run an MCP server",
	Long: `Run an MCP server with the specified name, image, or protocol scheme.

ToolHive supports five ways to run an MCP server:

1. From the registry:

	   $ thv run server-name [-- args...]

   Looks up the server in the registry and uses its predefined settings
   (transport, permissions, environment variables, etc.)

2. From a container image:

	   $ thv run ghcr.io/example/mcp-server:latest [-- args...]

   Runs the specified container image directly with the provided arguments

3. Using a protocol scheme:

	   $ thv run uvx://package-name [-- args...]
	   $ thv run npx://package-name [-- args...]
	   $ thv run go://package-name [-- args...]
	   $ thv run go://./local-path [-- args...]

   Automatically generates a container that runs the specified package
   using either uvx (Python with uv package manager), npx (Node.js),
   or go (Golang). For Go, you can also specify local paths starting
   with './' or '../' to build and run local Go projects. Without
   --transport or a registry entry, uvx:// packages use the stdio
   transport, unless --target-port or --stateless is set.

4. From an exported configuration:

	   $ thv run --from-config <path>

   Runs an MCP server using a previously exported configuration file.

5. Remote MCP server:

	   $ thv run <URL> [--name <name>]

   Runs a remote MCP server as a workload, proxying requests to the specified URL.
   This allows remote MCP servers to be managed like local workloads with full
   support for client configuration, tool filtering, import/export, etc.

#### Dynamic client registration

When no client credentials are provided, ToolHive automatically registers an OAuth client
with the authorization server using RFC 7591 dynamic client registration:

- No need to pre-configure client ID and secret
- Automatically discovers registration endpoint via OIDC
- Supports PKCE flow for enhanced security

The container will be started with the specified transport mode and
permission profile. Additional configuration can be provided via flags.

#### Network Configuration

You can specify the network mode for the container using the --network flag:

- Host networking: $ thv run --network host <image>
- Custom network: $ thv run --network my-network <image>
- Default (bridge): $ thv run <image>

The --network flag accepts a Docker-compatible network mode, except one that
joins a container or network ToolHive manages: "container:<name>" naming a
ToolHive container, or a ToolHive network (toolhive-external, or any network
whose name starts with "toolhive-").

Examples:
  # Run a server from the registry
  thv run fetch

  # Run a server with custom arguments and toolsets
  thv run github -- --toolsets repos

  # Run from a container image
  thv run ghcr.io/github/github-mcp-server

  # Run using a protocol scheme (Python with uv)
  thv run uvx://mcp-server-git

  # Run using npx (Node.js)
  thv run npx://@modelcontextprotocol/server-everything

  # Run a server in a specific group
  thv run fetch --group production

# Run a remote GitHub MCP server with authentication
thv run github-remote --remote-auth \
  --remote-auth-client-id <oauth-client-id> \
  --remote-auth-client-secret <oauth-client-secret>`,
	Args: func(cmd *cobra.Command, args []string) error {
		// If --from-config is provided, no args are required
		if runFlags.FromConfig != "" {
			return nil
		}
		// Otherwise, require at least 1 argument
		return cobra.MinimumNArgs(1)(cmd, args)
	},
	RunE: runCmdFunc,
	// Ignore unknown flags to allow passing flags to the MCP server
	FParseErrWhitelist: cobra.FParseErrWhitelist{
		UnknownFlags: true,
	},
}

var runFlags RunFlags

func init() {
	// Add run flags
	AddRunFlags(runCmd, &runFlags)

	runCmd.PreRunE = validateRunFlags

	// This is used for the K8s operator which wraps the run command, but shouldn't be visible to users.
	if err := runCmd.Flags().MarkHidden("k8s-pod-patch"); err != nil {
		slog.Warn(fmt.Sprintf("Error hiding flag: %v", err))
	}

	// Add OIDC validation flags
	AddOIDCFlags(runCmd)
}

func cleanupAndWait(workloadManager workloads.Manager, name string) {
	// Use Background context for cleanup operations. This function is called after the
	// workload has exited, and we need a fresh context with its own timeout to ensure
	// cleanup completes successfully regardless of the parent context state.
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cleanupCancel()

	complete, err := workloadManager.DeleteWorkloads(cleanupCtx, []string{name})
	if err != nil {
		slog.Warn(fmt.Sprintf("Failed to delete workload %q: %v", name, err)) // #nosec G706 -- name is a workload name we control
	} else if complete != nil {
		if err := complete(); err != nil {
			slog.Warn(fmt.Sprintf("DeleteWorkloads error for %q: %v", name, err)) // #nosec G706 -- name is a workload name we control
		}
	}
}

// nolint:gocyclo // This function is complex by design
func runCmdFunc(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	// Check if we should load configuration from a file
	if runFlags.FromConfig != "" {
		return runFromConfigFile(ctx)
	}

	// Get the name of the MCP server to run.
	// This may be a server name from the registry, a container image, a protocol scheme, or a remote URL.
	var serverOrImage string
	if len(args) > 0 {
		serverOrImage = args[0]
	}

	// Check if the server name is actually a URL (remote server)
	if serverOrImage != "" && networking.IsURL(serverOrImage) {
		runFlags.RemoteURL = serverOrImage
		// If no name is given, generate a name from the URL
		if runFlags.Name == "" {
			name, err := deriveRemoteName(serverOrImage)
			if err != nil {
				return err
			}
			runFlags.Name = name
		}
	}

	// Process command arguments using os.Args to find everything after --
	cmdArgs := parseCommandArguments(os.Args)

	// Print the processed command arguments for debugging
	slog.Debug(fmt.Sprintf("Processed cmdArgs: %v", cmdArgs)) // #nosec G706 -- cmdArgs are CLI arguments we control

	// Get debug mode flag
	debugMode, _ := cmd.Flags().GetBool("debug")

	return runSingleServer(ctx, &runFlags, serverOrImage, cmdArgs, debugMode, cmd, "")
}

// runSingleServer handles the core logic for running a single MCP server
func runSingleServer(ctx context.Context, runFlags *RunFlags, serverOrImage string, cmdArgs []string, debugMode bool, cmd *cobra.Command, groupName string) error { //nolint:lll
	// Create container runtime
	rt, err := container.NewFactory().Create(ctx)
	if err != nil {
		return fmt.Errorf("failed to create container runtime: %w", err)
	}
	workloadManager, err := workloads.NewManagerFromRuntime(rt)
	if err != nil {
		return fmt.Errorf("failed to create workload manager: %w", err)
	}
	if manager, ok := workloadManager.(*workloads.DefaultManager); ok {
		manager.OAuthOutput = os.Stderr
		defer manager.WaitForOAuthPrompts(ctx)
	}

	if runFlags.Name == "" {
		runFlags.Name = getworkloadDefaultName(ctx, serverOrImage)
		slog.Debug(fmt.Sprintf("No workload name specified, using generated name: %s", runFlags.Name))
	}
	exists, err := workloadManager.DoesWorkloadExist(ctx, runFlags.Name)
	if err != nil {
		return fmt.Errorf("failed to check if workload exists: %w", err)
	}
	if exists {
		return fmt.Errorf("workload with name '%s' already exists", runFlags.Name)
	}
	err = validateGroup(ctx, workloadManager, serverOrImage)
	if err != nil {
		return err
	}

	// Build the run configuration
	runnerConfig, err := BuildRunnerConfig(ctx, runFlags, serverOrImage, cmdArgs, debugMode, cmd, groupName)
	if err != nil {
		return err
	}

	// Enforce policy in the main process before saving state or spawning a
	// detached worker, so violations surface synchronously with a non-zero
	// exit code rather than silently failing in the background log.
	if err := runner.EagerCheckCreateServer(ctx, runnerConfig); err != nil {
		return fmt.Errorf("server creation blocked by policy: %w", err)
	}

	// Always save the run config to disk before starting (both foreground and detached modes)
	// NOTE: Save before secrets processing to avoid storing secrets in the state store
	if err := saveRunConfigCoordinated(ctx, runnerConfig, workloadManager); err != nil {
		return err
	}

	if runFlags.Foreground {
		return runForeground(ctx, workloadManager, runnerConfig)
	}

	return workloadManager.RunWorkloadDetached(ctx, runnerConfig)
}

// saveRunConfigCoordinated serializes ordinary run-config persistence against
// any concurrent or crashed --from-config import transaction and rejects
// cross-runtime saved-config overwrites.
func saveRunConfigCoordinated(
	ctx context.Context,
	runConfig *runner.RunConfig,
	workloadManager workloads.Manager,
) error {
	return workloads.SaveRunConfigCoordinated(ctx, workloadManager, runConfig)
}

// deriveRemoteName extracts a name from a remote URL
func deriveRemoteName(remoteURL string) (string, error) {
	parsedURL, err := url.Parse(remoteURL)
	if err != nil {
		return "", fmt.Errorf("invalid remote URL: %w", err)
	}

	// Use the hostname as the base name
	hostname := parsedURL.Hostname()
	if hostname == "" {
		return "", fmt.Errorf("could not extract hostname from URL: %s", remoteURL)
	}

	// Remove common TLDs and use the main domain name
	parts := strings.Split(hostname, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2], nil
	}

	return hostname, nil
}

// getworkloadDefaultName generates a default workload name based on the serverOrImage input
// This function reuses the existing system's naming logic to ensure consistency
func getworkloadDefaultName(_ context.Context, serverOrImage string) string {
	// If it's a protocol scheme (uvx://, npx://, go://)
	if runner.IsImageProtocolScheme(serverOrImage) {
		// Extract package name from protocol scheme using the existing parseProtocolScheme logic
		_, packageName, err := runner.ParseProtocolScheme(serverOrImage)
		if err != nil {
			return ""
		}

		// Use the existing packageNameToImageName function from the runner package
		return runner.PackageNameToImageName(packageName)
	}

	// If it's a URL (remote server)
	if networking.IsURL(serverOrImage) {
		name, err := deriveRemoteName(serverOrImage)
		if err != nil {
			return ""
		}
		return name
	}

	// Check if it's a server name from registry (including reverse-DNS names with slashes)
	if !strings.Contains(serverOrImage, "://") && !strings.Contains(serverOrImage, ":") {
		// Check if this is a registry server name by attempting to look it up
		provider, err := registry.GetDefaultProvider()
		if err == nil {
			_, err := provider.GetServer(serverOrImage)
			if err == nil {
				// It's a valid registry server name - sanitize for container/filesystem use
				// Replace dots and slashes with dashes to create a valid workload name
				sanitized := strings.ReplaceAll(serverOrImage, ".", "-")
				sanitized = strings.ReplaceAll(sanitized, "/", "-")
				return sanitized
			}
		}
	}

	// For container images, use the existing container.GetOrGenerateContainerName logic
	// We pass empty string as containerName to force generation, and extract the baseName
	_, baseName := container.GetOrGenerateContainerName("", serverOrImage)
	return baseName
}

func runForeground(ctx context.Context, workloadManager workloads.Manager, runnerConfig *runner.RunConfig) error {

	errCh := make(chan error, 1)
	go func() {
		errCh <- workloadManager.RunWorkload(ctx, runnerConfig)
	}()

	// workloadManager.RunWorkload will block until the context is cancelled
	// or an unrecoverable error is returned. In either case, it will stop the server.
	// We wait until workloadManager.RunWorkload exits before deleting the workload,
	// so stopping and deleting don't race.
	//
	// There's room for improvement in the factoring here.
	// Shutdown and cancellation logic is unnecessarily spread across two goroutines.
	err := <-errCh
	if !process.IsDetached() &&
		!shouldSkipForegroundCleanup(err, runnerConfig.Deployer) &&
		!isWorkloadStoppingOrStopped(workloadManager, runnerConfig.BaseName) {
		// #nosec G706 -- BaseName is from our config
		slog.Info(fmt.Sprintf("RunWorkload Exited. Error: %v, stopping server %q", err, runnerConfig.BaseName))
		cleanupAndWait(workloadManager, runnerConfig.BaseName)
	}
	return err

}

// isWorkloadStoppingOrStopped reports whether the workload was stopped
// externally (for example via `thv stop`). In that case, foreground exit must
// preserve the workload's stopped state instead of deleting it.
func isWorkloadStoppingOrStopped(workloadManager workloads.Manager, name string) bool {
	if workloadManager == nil || name == "" {
		return false
	}

	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	workload, err := workloadManager.GetWorkload(lookupCtx, name)
	if err != nil {
		slog.Debug("failed to check workload status before foreground cleanup",
			"workload", name, "error", err)
		return false
	}

	return workload.Status == runtime.WorkloadStatusStopping ||
		workload.Status == runtime.WorkloadStatusStopped
}

// shouldSkipForegroundCleanup reports whether err came from a failed
// DeployWorkload on a runtime that already performed a complete,
// deployment-scoped rollback (so generic DeleteWorkloads cleanup is unneeded
// and would risk deleting a concurrent winning deployment). Runtimes without
// atomic post-creation rollback (such as Docker/Podman) still run cleanup.
func shouldSkipForegroundCleanup(err error, target any) bool {
	if !errors.Is(err, runner.ErrWorkloadSetupFailed) {
		return false
	}
	rb, ok := target.(runtime.AtomicDeployRollback)
	return ok && rb.HasAtomicDeployRollback()
}

func validateGroup(ctx context.Context, workloadsManager workloads.Manager, serverOrImage string) error {
	workloadName := runFlags.Name
	if workloadName == "" {
		// For protocol schemes without an explicit name, skip group validation.
		// Protocol schemes (like npx://@scope/package) contain characters that are invalid
		// for filesystem operations. The actual workload name will be generated during
		// the build process (in BuildRunnerConfig) where it gets properly sanitized.
		// Since the workload doesn't exist yet with the protocol URL as its name,
		// and we can't check for conflicts without the final sanitized name,
		// we defer group validation to when the workload is actually created.
		if runner.IsImageProtocolScheme(serverOrImage) {
			return nil
		}
		workloadName = serverOrImage
	}

	// Create group manager
	groupManager, err := groups.NewManager()
	if err != nil {
		return fmt.Errorf("failed to create group manager: %w", err)
	}

	// Check if the workload is already in a group
	workload, err := workloadsManager.GetWorkload(ctx, workloadName)
	if err != nil {
		// If the workload does not exist, we can proceed to create it
		if !errors.Is(err, runtime.ErrWorkloadNotFound) {
			return fmt.Errorf("failed to get workload: %w", err)
		}
	} else if workload.Group != "" && workload.Group != runFlags.Group {
		return fmt.Errorf("workload '%s' is already in group '%s'", workloadName, workload.Group)
	}

	if runFlags.Group != "" {
		// Validate that the group specified exists
		exists, err := groupManager.Exists(ctx, runFlags.Group)
		if err != nil {
			return fmt.Errorf("failed to check if group exists: %w", err)
		}
		if !exists {
			return fmt.Errorf("group '%s' does not exist", runFlags.Group)
		}
	}
	return nil
}

// parseCommandArguments processes command-line arguments to find everything after the -- separator
// which are the arguments to be passed to the MCP server
func parseCommandArguments(args []string) []string {
	var cmdArgs []string
	for i, arg := range args {
		if arg == "--" && i < len(args)-1 {
			// Found the separator, take everything after it
			cmdArgs = args[i+1:]
			break
		}
	}
	return cmdArgs
}

// ValidateAndNormaliseHostFlag validates and normalizes the host flag resolving it to an IP address if hostname is provided
func ValidateAndNormaliseHostFlag(host string) (string, error) {
	// Check if the host is a valid IP address
	ip := net.ParseIP(host)
	if ip != nil {
		if ip.To4() == nil {
			return "", fmt.Errorf("IPv6 addresses are not supported: %s", host)
		}
		return host, nil
	}

	// If not an IP address, resolve the hostname to an IP address
	addrs, err := net.LookupHost(host)
	if err != nil {
		return "", fmt.Errorf("invalid host: %s", host)
	}

	// Use the first IPv4 address found
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip != nil && ip.To4() != nil {
			return ip.String(), nil
		}
	}

	return "", fmt.Errorf("could not resolve host: %s", host)
}

// runFromConfigFile loads a run configuration from a file and executes it
func runFromConfigFile(ctx context.Context) error {
	// Open and read the configuration file
	configFile, err := os.Open(runFlags.FromConfig)
	if err != nil {
		return fmt.Errorf("failed to open configuration file '%s': %w", runFlags.FromConfig, err)
	}
	defer func() {
		// Non-fatal: file cleanup failure after reading
		_ = configFile.Close()
	}()

	// Deserialize the configuration without side effects so legacy credential
	// migration cannot persist state before validation, policy checks, and
	// transaction snapshotting succeed.
	runConfig, err := runner.ReadJSONForImport(configFile)
	if err != nil {
		return fmt.Errorf("failed to parse configuration file: %w", err)
	}

	// Create container runtime
	rt, err := container.NewFactory().Create(ctx)
	if err != nil {
		return fmt.Errorf("failed to create container runtime: %w", err)
	}

	if err := prepareImportedRunConfig(runConfig, rt); err != nil {
		return err
	}

	// Create workload manager
	workloadManager, err := workloads.NewManagerFromRuntime(rt)
	if err != nil {
		return fmt.Errorf("failed to create workload manager: %w", err)
	}
	if manager, ok := workloadManager.(*workloads.DefaultManager); ok {
		manager.OAuthOutput = os.Stderr
		defer manager.WaitForOAuthPrompts(ctx)
	}

	// Enforce policy in the main process before saving state or spawning a
	// detached worker, so violations surface synchronously with a non-zero
	// exit code rather than silently failing in the background log.
	if err := runner.EagerCheckCreateServer(ctx, runConfig); err != nil {
		return fmt.Errorf("server creation blocked by policy: %w", err)
	}

	// Non-persistent stores (such as KubernetesStore, which discards writes and
	// always reports configs as absent) cannot use local file journaling or
	// read-back verification. Keep conflict/running validation and proceed
	// directly through the standard save/run path.
	if !importtx.IsPersistentStore() {
		return runImportedConfigNonPersistent(ctx, runConfig, rt, workloadManager)
	}

	// Serialize import validation, state persistence, and detached spawn per
	// workload so concurrent imports cannot snapshot uncommitted state or
	// overwrite each other's rollback.
	if runFlags.Foreground {
		return runImportedConfigForeground(ctx, runConfig, rt, workloadManager)
	}

	return launchDetachedImport(ctx, runConfig, rt, workloadManager)
}

func runImportedConfigNonPersistent(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
	workloadManager workloads.Manager,
) error {
	if err := checkImportedWorkloadNotActive(ctx, workloadManager, runConfig.BaseName); err != nil {
		return err
	}
	if err := validateImportedConfigContainerConflict(ctx, runConfig, rt); err != nil {
		return err
	}
	migratedSecrets, err := runConfig.MigrateCredentials()
	if err != nil {
		return fmt.Errorf("failed to migrate imported credentials: %w", err)
	}
	if err := runConfig.SaveState(ctx); err != nil {
		importtx.CleanupMigratedSecrets(ctx, migratedSecrets)
		return fmt.Errorf("failed to save run configuration: %w", err)
	}
	var runErr error
	if runFlags.Foreground {
		runErr = workloadManager.RunWorkload(ctx, runConfig)
	} else {
		runErr = workloadManager.RunWorkloadDetached(ctx, runConfig)
	}
	if runErr != nil && !errors.Is(runErr, runner.ErrContainerExitedRestartNeeded) {
		if runFlags.Foreground && !process.IsDetached() &&
			!shouldSkipForegroundCleanup(runErr, runConfig.Deployer) &&
			!isWorkloadStoppingOrStopped(workloadManager, runConfig.BaseName) {
			cleanupAndWait(workloadManager, runConfig.BaseName)
		}
		importtx.CleanupMigratedSecrets(ctx, migratedSecrets)
	}
	return runErr
}

func runImportedConfigForeground(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
	workloadManager workloads.Manager,
) error {
	tx, err := beginImportTransaction(ctx, runConfig, rt, workloadManager, false)
	if err != nil {
		return err
	}
	err = workloadManager.RunWorkload(ctx, runConfig)
	if err != nil {
		finishImportAfterFailure(ctx, workloadManager, runConfig.Deployer, runConfig.BaseName, tx.AttemptID, err)
		return err
	}
	importtx.Clear(runConfig.BaseName, tx.AttemptID)
	return nil
}

var reservedImportedLabels = map[string]struct{}{
	labels.LabelAuxiliary:         {},
	"toolhive-auxiliary-workload": {},
	"toolhive-owner":              {},
	"toolhive-proxy-role":         {},
	"toolhive-config-dir":         {},
	"toolhive-deploy-id":          {},
	"toolhive-inspector-instance": {},
}

func prepareImportedRunConfig(runConfig *runner.RunConfig, rt runtime.Runtime) error {
	for k := range runConfig.ContainerLabels {
		if _, reserved := reservedImportedLabels[k]; reserved {
			return fmt.Errorf("label %q is reserved for internal ToolHive use", k)
		}
	}
	if runConfig.BaseName == "" && runConfig.Name != "" {
		runConfig.BaseName = runConfig.Name
	}
	runConfig.WithContainerName()
	runConfig.WithStandardLabels()

	runConfig.Deployer = rt
	if runConfig.RemoteURL == "" {
		if family := runtime.Family(rt); family != "" {
			runConfig.ContainerRuntime = family
		}
	} else {
		runConfig.ContainerRuntime = ""
	}
	return nil
}

func validateAndSnapshotImportedState(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
) ([]byte, bool, error) {
	if err := validateImportedConfigContainerConflict(ctx, runConfig, rt); err != nil {
		return nil, false, err
	}
	return validateImportedSavedState(ctx, runConfig, rt)
}

func validateImportedConfigContainerConflict(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
) error {
	if runConfig == nil || rt == nil || runConfig.RemoteURL != "" {
		return nil
	}
	targetBase := runConfig.BaseName
	if targetBase == "" {
		targetBase = runConfig.Name
	}
	if runConfig.ContainerName != "" {
		if err := checkImportedContainerTarget(ctx, rt, runConfig.ContainerName, targetBase, runConfig.ContainerName); err != nil {
			return err
		}
	}
	if targetBase != "" && targetBase != runConfig.ContainerName {
		if err := checkImportedContainerTarget(ctx, rt, targetBase, targetBase, runConfig.ContainerName); err != nil {
			return err
		}
	}
	return nil
}

func checkImportedContainerTarget(
	ctx context.Context,
	rt runtime.Runtime,
	lookupName, targetBase, targetContainerName string,
) error {
	existing, err := rt.GetWorkloadInfo(ctx, lookupName)
	if err != nil {
		if errors.Is(err, runtime.ErrWorkloadNotFound) {
			return nil
		}
		return fmt.Errorf("failed to inspect existing container %q before import: %w", lookupName, err)
	}
	if labels.IsAuxiliaryWorkload(existing.Labels) {
		return fmt.Errorf(
			"container %q exists as an auxiliary ToolHive workload and cannot be imported as workload %q",
			existing.Name, targetBase,
		)
	}
	existingBase := labels.GetContainerBaseName(existing.Labels)
	if existingBase == "" {
		existingBase = existing.Name
	}
	if existingBase != "" && targetBase != "" && existingBase != targetBase {
		return fmt.Errorf(
			"container %q belongs to workload %q and cannot be imported as workload %q",
			existing.Name, existingBase, targetBase,
		)
	}
	if targetContainerName != "" && existing.Name != "" && existing.Name != targetContainerName {
		return fmt.Errorf(
			"workload %q already has container %q and cannot be imported with container %q",
			targetBase, existing.Name, targetContainerName,
		)
	}
	if existing.IsRunning() {
		return fmt.Errorf(
			"workload %q has a running container %q; stop it before importing a new configuration",
			targetBase, existing.Name,
		)
	}
	return nil
}

func validateImportedSavedState(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
) ([]byte, bool, error) {
	if runConfig == nil {
		return nil, false, nil
	}
	baseName := runConfig.BaseName
	if baseName == "" {
		baseName = runConfig.Name
	}
	if baseName == "" {
		return nil, false, nil
	}

	reader, err := state.LoadRunConfigJSON(ctx, baseName)
	if err != nil {
		if errors.Is(err, workloaderrors.ErrRunConfigNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to inspect existing saved configuration for %q before import: %w", baseName, err)
	}
	prevBytes, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr != nil {
		return nil, false, fmt.Errorf("failed to read existing saved configuration for %q before import: %w", baseName, readErr)
	}

	var prev savedImportOwnership
	if err := json.Unmarshal(prevBytes, &prev); err != nil {
		return nil, false, fmt.Errorf("existing saved configuration for %q is unreadable and cannot be overwritten: %w", baseName, err)
	}
	if err := checkImportedSavedOwnership(baseName, prev, runConfig, rt); err != nil {
		return nil, false, err
	}
	return prevBytes, true, nil
}

type savedImportOwnership struct {
	ContainerName    string `json:"container_name"`
	ContainerRuntime string `json:"container_runtime"`
	RemoteURL        string `json:"remote_url"`
}

func checkImportedSavedOwnership(
	baseName string,
	prev savedImportOwnership,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
) error {
	prevIsRemote := strings.TrimSpace(prev.RemoteURL) != ""
	importIsRemote := strings.TrimSpace(runConfig.RemoteURL) != ""
	if prevIsRemote != importIsRemote {
		return fmt.Errorf(
			"workload %q already exists with a different workload type (remote=%t) and cannot be overwritten by import",
			baseName, prevIsRemote,
		)
	}
	if importIsRemote {
		return nil
	}
	activeFamily := runtime.Family(rt)
	savedRuntime := strings.TrimSpace(prev.ContainerRuntime)
	if savedRuntime == "" {
		// Pre-upgrade local container configs without container_runtime were
		// created by the Docker family (Docker/Podman/Colima).
		savedRuntime = string(runtime.TypeDocker)
	}
	if activeFamily != "" && savedRuntime != activeFamily {
		return fmt.Errorf(
			"workload %q is managed by the %q runtime, but the active runtime is %q (re-run with TOOLHIVE_RUNTIME=%s)",
			baseName, savedRuntime, activeFamily, savedRuntime,
		)
	}
	savedContainer := strings.TrimSpace(prev.ContainerName)
	if savedContainer != "" && runConfig.ContainerName != "" && savedContainer != runConfig.ContainerName {
		return fmt.Errorf(
			"workload %q already owns container %q and cannot be overwritten with container %q",
			baseName, savedContainer, runConfig.ContainerName,
		)
	}
	return nil
}

func beginImportTransaction(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
	workloadManager workloads.Manager,
	detached bool,
) (*importtx.Transaction, error) {
	releaseLock, err := importtx.AcquireLock(ctx, runConfig.BaseName)
	if err != nil {
		return nil, err
	}
	defer releaseLock()

	return beginImportTransactionLocked(ctx, runConfig, rt, workloadManager, detached)
}

func checkImportedWorkloadSupervisor(
	ctx context.Context,
	workloadManager workloads.Manager,
	baseName string,
) (staleLocalStarting bool, err error) {
	// Prefer reading status and supervisor PID identity from a single locked
	// status-file snapshot so a concurrent foreground startup (which atomically
	// writes status=starting together with its live PID) can never be observed
	// with a stale dead PID from an earlier run.
	if snapProvider, ok := workloadManager.(workloadStatusSnapshotProvider); ok {
		snap, exists, snapErr := snapProvider.WorkloadStatusSnapshot(ctx, baseName)
		if snapErr == nil && exists {
			return checkImportedWorkloadSnapshot(baseName, snap)
		}
	}

	pid, createTime, pidErr := lookupImportedWorkloadPID(ctx, workloadManager, baseName)
	if pidErr != nil || pid <= 0 || pid == os.Getpid() {
		return false, nil
	}
	if process.IsAliveWithCreateTime(pid, createTime) {
		return false, fmt.Errorf(
			"workload %q has an active supervisor process (pid %d); stop it before importing a new configuration",
			baseName, pid,
		)
	}
	return true, nil
}

func checkImportedWorkloadSnapshot(baseName string, snap statuses.StatusSnapshot) (staleLocalStarting bool, err error) {
	deadRecordedSupervisor := false
	if snap.ProcessID > 0 && snap.ProcessID != os.Getpid() {
		if process.IsAliveWithCreateTime(snap.ProcessID, snap.ProcessCreateTime) {
			return false, fmt.Errorf(
				"workload %q has an active supervisor process (pid %d); stop it before importing a new configuration",
				baseName, snap.ProcessID,
			)
		}
		deadRecordedSupervisor = true
	}
	if snap.Status == runtime.WorkloadStatusStarting {
		if !deadRecordedSupervisor {
			return false, fmt.Errorf(
				"workload %q is currently active (status: %s); stop it before importing a new configuration",
				baseName, snap.Status,
			)
		}
		return true, nil
	}
	return false, nil
}

func checkImportedWorkloadNotActive(
	ctx context.Context,
	workloadManager workloads.Manager,
	baseName string,
) error {
	if workloadManager == nil || baseName == "" {
		return nil
	}

	staleLocalStarting, err := checkImportedWorkloadSupervisor(ctx, workloadManager, baseName)
	if err != nil {
		return err
	}

	if wl, wlErr := workloadManager.GetWorkload(ctx, baseName); wlErr == nil {
		// Remote proxies stay running in starting/running/unhealthy/auth_retrying/
		// unauthenticated states and can be stopped with `thv stop`. Local
		// container workloads stopped via foreground Ctrl-C can drift to
		// `unhealthy` with PID 0 and no running container, and local workloads
		// killed while starting can stay in `starting` with a dead (or reused)
		// supervisor PID. For local workloads, keep `running` active, treat
		// `starting` as stale only when the same locked snapshot observed
		// `starting` with a dead/reused non-current supervisor PID (so a live
		// startup that began concurrently or has no PID yet stays blocked), and
		// rely on the live-PID check above plus direct container conflict
		// validation for `unhealthy`.
		active := false
		if wl.Remote {
			active = workloads.IsActiveWorkloadStatus(wl.Status)
		} else if wl.Status == runtime.WorkloadStatusRunning ||
			(wl.Status == runtime.WorkloadStatusStarting && !staleLocalStarting) {
			active = true
		}
		if active {
			return fmt.Errorf(
				"workload %q is currently active (status: %s); stop it before importing a new configuration",
				baseName, wl.Status,
			)
		}
	}
	return nil
}

func lookupImportedWorkloadPID(
	ctx context.Context,
	workloadManager workloads.Manager,
	baseName string,
) (int, int64, error) {
	if ctProvider, ok := workloadManager.(workloadPIDCreateTimeProvider); ok {
		return ctProvider.WorkloadPIDWithCreateTime(ctx, baseName)
	}
	if pidProvider, ok := workloadManager.(workloadPIDProvider); ok {
		pid, err := pidProvider.WorkloadPID(ctx, baseName)
		return pid, 0, err
	}
	return 0, 0, nil
}

func beginImportTransactionLocked(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
	workloadManager workloads.Manager,
	detached bool,
) (*importtx.Transaction, error) {
	alreadyRunning := false
	if workloadManager != nil {
		wl, wlErr := workloadManager.GetWorkload(ctx, runConfig.BaseName)
		alreadyRunning = wlErr == nil && wl.Status == runtime.WorkloadStatusRunning
	}
	if err := importtx.PrepareLocked(ctx, runConfig.BaseName, alreadyRunning); err != nil {
		return nil, err
	}
	if err := checkImportedWorkloadNotActive(ctx, workloadManager, runConfig.BaseName); err != nil {
		return nil, err
	}

	prevState, hadPrevState, err := validateAndSnapshotImportedState(ctx, runConfig, rt)
	if err != nil {
		return nil, err
	}
	prevStatusBytes, hadPrevStatus, err := importtx.ReadCurrentStatusBytes(ctx, runConfig.BaseName)
	if err != nil {
		return nil, fmt.Errorf("failed to snapshot existing status for %q before import: %w", runConfig.BaseName, err)
	}

	migratedSecrets, err := runConfig.MigrateCredentials()
	if err != nil {
		return nil, fmt.Errorf("failed to migrate imported credentials: %w", err)
	}

	intendedBytes, err := runConfig.MarshalStateJSON()
	if err != nil {
		// SaveState has not run yet, so cleaning up newly migrated secrets is safe.
		importtx.CleanupMigratedSecrets(ctx, migratedSecrets)
		return nil, fmt.Errorf("failed to serialize run configuration for %q: %w", runConfig.BaseName, err)
	}

	// Write-ahead recovery journal: durably record the intended config digest,
	// prior state, and migrated secrets before SaveState so a crash after
	// SaveState can recover only this import's exact bytes and can never clobber
	// a subsequent ordinary `thv run`.
	tx, err := importtx.StageLocked(ctx, importtx.RecordInput{
		BaseName:        runConfig.BaseName,
		IntendedBytes:   intendedBytes,
		PrevBytes:       prevState,
		HadPrev:         hadPrevState,
		PrevStatusBytes: prevStatusBytes,
		HadPrevStatus:   hadPrevStatus,
		MigratedSecrets: migratedSecrets,
		Detached:        detached,
	})
	if err != nil {
		// SaveState has not run yet, so cleaning up newly migrated secrets is safe.
		importtx.CleanupMigratedSecrets(ctx, migratedSecrets)
		return nil, err
	}

	if err := runConfig.SaveState(ctx); err != nil {
		if rbErr := importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID); rbErr != nil {
			return nil, fmt.Errorf("failed to save run configuration: %w (rollback also failed: %w)", err, rbErr)
		}
		return nil, fmt.Errorf("failed to save run configuration: %w", err)
	}

	if err := importtx.SealLocked(ctx, tx); err != nil {
		return nil, err
	}
	return tx, nil
}

type workloadPIDProvider interface {
	WorkloadPID(ctx context.Context, workloadName string) (int, error)
}

type workloadPIDCreateTimeProvider interface {
	WorkloadPIDWithCreateTime(ctx context.Context, workloadName string) (int, int64, error)
}

type workloadStatusSnapshotProvider interface {
	WorkloadStatusSnapshot(ctx context.Context, workloadName string) (statuses.StatusSnapshot, bool, error)
}

func launchDetachedImport(
	ctx context.Context,
	runConfig *runner.RunConfig,
	rt runtime.Runtime,
	workloadManager workloads.Manager,
) error {
	releaseLock, err := importtx.AcquireLock(ctx, runConfig.BaseName)
	if err != nil {
		return err
	}
	defer releaseLock()

	tx, err := beginImportTransactionLocked(ctx, runConfig, rt, workloadManager, true)
	if err != nil {
		return err
	}

	// Pass the attempt ID and workload base name only to this detached child so
	// both early main() failures and restartSingleWorkload can claim or roll back
	// if background startup fails before reaching running.
	if setErr := os.Setenv(importtx.AttemptEnv, tx.AttemptID); setErr != nil {
		_ = importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID)
		return fmt.Errorf("failed to configure detached import environment: %w", setErr)
	}
	if setErr := os.Setenv(importtx.WorkloadEnv, runConfig.BaseName); setErr != nil {
		_ = os.Unsetenv(importtx.AttemptEnv)
		_ = importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID)
		return fmt.Errorf("failed to configure detached import workload environment: %w", setErr)
	}
	defer func() {
		_ = os.Unsetenv(importtx.AttemptEnv)
		_ = os.Unsetenv(importtx.WorkloadEnv)
	}()

	if err := workloadManager.RunWorkloadDetached(ctx, runConfig); err != nil {
		_ = importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID)
		return err
	}

	// Record the spawned detached child PID in the pending journal before
	// releasing the import lock. That way, even if the parent exits immediately
	// before the child reaches Claim, a concurrent import sees the live child
	// PID instead of treating the transaction as abandoned. If handoff fails,
	// stop the detached child best-effort and roll back so the pending journal
	// is never left pointing at an exiting parent PID.
	if pidProvider, ok := workloadManager.(workloadPIDProvider); ok {
		childPID, pidErr := pidProvider.WorkloadPID(ctx, runConfig.BaseName)
		if pidErr != nil || childPID <= 0 {
			stopDetachedImportBestEffort(ctx, workloadManager, runConfig.BaseName)
			_ = importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID)
			if pidErr != nil {
				return fmt.Errorf("failed to locate detached child PID for %q: %w", runConfig.BaseName, pidErr)
			}
			return fmt.Errorf("failed to locate detached child PID for %q: invalid pid %d", runConfig.BaseName, childPID)
		}
		if updateErr := importtx.UpdatePIDLocked(runConfig.BaseName, tx.AttemptID, childPID); updateErr != nil {
			stopDetachedImportBestEffort(ctx, workloadManager, runConfig.BaseName)
			_ = importtx.RollbackLocked(ctx, runConfig.BaseName, tx.AttemptID)
			return fmt.Errorf("failed to record detached child PID %d in pending import journal: %w", childPID, updateErr)
		}
	}
	return nil
}

func stopDetachedImportBestEffort(ctx context.Context, workloadManager workloads.Manager, baseName string) {
	if workloadManager == nil || baseName == "" {
		return
	}
	stopComplete, stopErr := workloadManager.StopWorkloads(ctx, []string{baseName})
	if stopErr != nil {
		slog.Warn("failed to stop detached workload after import handoff error",
			"workload", baseName, "error", stopErr)
		return
	}
	if stopComplete != nil {
		if waitErr := stopComplete(); waitErr != nil {
			slog.Warn("detached workload stop returned error after import handoff failure",
				"workload", baseName, "error", waitErr)
		}
	}
}

// validateRunFlags validates run command flags
func validateRunFlags(cmd *cobra.Command, args []string) error {
	// Validate group flag
	if err := validateGroupFlag()(cmd, args); err != nil {
		return err
	}

	// Validate --remote-auth-resource flag (RFC 8707)
	if resourceFlag := cmd.Flags().Lookup("remote-auth-resource"); resourceFlag != nil && resourceFlag.Changed {
		resource := resourceFlag.Value.String()
		if resource != "" {
			if err := httpval.ValidateResourceURI(resource); err != nil {
				return fmt.Errorf("invalid --remote-auth-resource: %w", err)
			}
		}
	}

	// Validate --from-config flag usage
	fromConfigFlag := cmd.Flags().Lookup("from-config")
	if fromConfigFlag != nil && fromConfigFlag.Value.String() != "" {
		// When --from-config is used, only execution-related flags are allowed
		// Execution-related flags control HOW to run (foreground vs detached)
		// Configuration flags control WHAT to run and should not be mixed with --from-config
		allowedFlags := map[string]bool{
			"from-config": true,
			"foreground":  true,
			"debug":       true, // Debug is also an execution flag
		}

		var conflictingFlags []string
		cmd.Flags().VisitAll(func(flag *pflag.Flag) {
			// Skip allowed flags and only check flags that were changed
			if !allowedFlags[flag.Name] && flag.Changed {
				conflictingFlags = append(conflictingFlags, "--"+flag.Name)
			}
		})

		if len(conflictingFlags) > 0 {
			return fmt.Errorf("--from-config cannot be used with other configuration flags: %v", conflictingFlags)
		}
	}

	// Show deprecation warning if --proxy-mode is explicitly set to SSE
	proxyModeFlag := cmd.Flags().Lookup("proxy-mode")
	if proxyModeFlag != nil && proxyModeFlag.Changed && proxyModeFlag.Value.String() == "sse" {
		slog.Warn("The 'sse' proxy mode is deprecated and will be removed in a future release. " +
			"Please migrate to 'streamable-http' (the new default).")
	}

	return nil
}
