// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	tea "charm.land/bubbletea/v2"

	regtypes "github.com/stacklok/toolhive-core/registry/types"
	cfg "github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/runner/retriever"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/workloads"
)

// actionDoneMsg is sent when a stop/restart/delete action completes.
type actionDoneMsg struct {
	action string // "stopped", "restarted", "deleted"
	name   string // workload name
	err    error
}

// stopWorkload returns a tea.Cmd that stops the named workload.
func stopWorkload(ctx context.Context, manager workloads.Manager, name string) tea.Cmd {
	return func() tea.Msg {
		fn, err := manager.StopWorkloads(ctx, []string{name})
		if err != nil {
			return actionDoneMsg{action: "stopped", name: name, err: err}
		}
		return actionDoneMsg{action: "stopped", name: name, err: fn()}
	}
}

// deleteWorkload returns a tea.Cmd that removes the named workload.
func deleteWorkload(ctx context.Context, manager workloads.Manager, name string) tea.Cmd {
	return func() tea.Msg {
		fn, err := manager.DeleteWorkloads(ctx, []string{name})
		if err != nil {
			return actionDoneMsg{action: "deleted", name: name, err: err}
		}
		return actionDoneMsg{action: "deleted", name: name, err: fn()}
	}
}

// restartWorkload returns a tea.Cmd that restarts the named workload.
func restartWorkload(ctx context.Context, manager workloads.Manager, name string) tea.Cmd {
	return func() tea.Msg {
		fn, err := manager.RestartWorkloads(ctx, []string{name}, false)
		if err != nil {
			return actionDoneMsg{action: "restarted", name: name, err: err}
		}
		return actionDoneMsg{action: "restarted", name: name, err: fn()}
	}
}

// runFormResultMsg is sent when a "run from registry" command completes.
type runFormResultMsg struct {
	name   string
	server string
	err    error
}

// runFromRegistry returns a tea.Cmd that builds a RunConfig from registry
// metadata and launches the workload via the in-process workloads manager.
// This avoids shelling out to `thv run`, which leaks secrets in
// /proc/<pid>/cmdline and introduces unnecessary subprocess complexity.
func runFromRegistry(
	ctx context.Context,
	manager workloads.Manager,
	item regtypes.ServerMetadata,
	workloadName string,
	secrets, envs map[string]string,
) tea.Cmd {
	return func() tea.Msg {
		serverName := item.GetName()

		runCfg, err := buildRunConfigFromRegistry(ctx, item, workloadName, secrets, envs)
		if err != nil {
			return runFormResultMsg{name: workloadName, server: serverName, err: err}
		}

		// Enforce policy before saving state so violations surface immediately.
		if err := runner.EagerCheckCreateServer(ctx, runCfg); err != nil {
			return runFormResultMsg{name: workloadName, server: serverName,
				err: fmt.Errorf("server creation blocked by policy: %w", err)}
		}

		// Persist the config before starting with import-lock and cross-runtime
		// ownership coordination (both foreground and detached need this).
		if err := workloads.SaveRunConfigCoordinated(ctx, manager, runCfg); err != nil {
			return runFormResultMsg{name: workloadName, server: serverName,
				err: fmt.Errorf("save run configuration: %w", err)}
		}

		if err := manager.RunWorkloadDetached(ctx, runCfg); err != nil {
			return runFormResultMsg{name: workloadName, server: serverName, err: err}
		}

		return runFormResultMsg{name: workloadName, server: serverName}
	}
}

// validateAndMergeEnvVars validates that no key contains '=' and merges
// secrets and env vars into a single map for the run config builder.
func validateAndMergeEnvVars(secrets, envs map[string]string) (map[string]string, error) {
	for k := range secrets {
		if strings.ContainsRune(k, '=') {
			return nil, fmt.Errorf("invalid secret name %q: must not contain '='", k)
		}
	}
	for k := range envs {
		if strings.ContainsRune(k, '=') {
			return nil, fmt.Errorf("invalid env var name %q: must not contain '='", k)
		}
	}
	merged := make(map[string]string, len(secrets)+len(envs))
	for k, v := range secrets {
		merged[k] = v
	}
	for k, v := range envs {
		merged[k] = v
	}
	return merged, nil
}

// permissionProfileName extracts the permission profile name from ImageMetadata,
// returning "" if none is set or the name is "none".
func permissionProfileName(img *regtypes.ImageMetadata) string {
	if img == nil || img.Permissions == nil {
		return ""
	}
	if name := img.Permissions.Name; name != "" && name != "none" {
		return name
	}
	return ""
}

// buildRunConfigFromRegistry constructs a runner.RunConfig from the registry
// metadata and the form field values. It mirrors the logic in
// cmd/thv/app/run_flags.go BuildRunnerConfig but only for the subset of
// options relevant to a TUI "run from registry" flow.
func buildRunConfigFromRegistry(
	ctx context.Context,
	item regtypes.ServerMetadata,
	workloadName string,
	secrets, envs map[string]string,
) (*runner.RunConfig, error) {
	serverName := item.GetName()

	mergedEnvVars, err := validateAndMergeEnvVars(secrets, envs)
	if err != nil {
		return nil, err
	}

	// Extract ImageMetadata if available (needed for the builder).
	var imageMetadata *regtypes.ImageMetadata
	if img, ok := item.(*regtypes.ImageMetadata); ok && img != nil {
		imageMetadata = img
	}

	// Resolve the image URL from the registry (no pull yet).
	imageURL, serverMetadata, err := retriever.ResolveMCPServer(
		ctx, serverName, "" /* caCertPath */, retriever.VerifyImageWarn, "" /* groupName */, nil)
	if err != nil {
		return nil, fmt.Errorf("resolve MCP server %s: %w", serverName, err)
	}

	// Resolve the transport: prefer registry metadata, default to streamable-http.
	transportType := item.GetTransport()
	if transportType == "" {
		transportType = "streamable-http"
	}

	// Load application config for registry source URLs.
	configProvider := cfg.NewProvider()
	appConfig, loadErr := configProvider.LoadOrCreateConfig()
	if loadErr != nil {
		slog.Warn("failed to load application config, registry source URLs will be empty", "error", loadErr)
	}
	regAPIURL, regURL := runner.ResolveRegistrySourceURLs(serverMetadata, appConfig)
	regServerName := runner.ResolveRegistryServerName(serverMetadata)

	runConfig, err := runner.NewRunConfigBuilder(
		ctx,
		imageMetadata,
		mergedEnvVars,
		&runner.DetachedEnvVarValidator{},
		runner.WithName(workloadName),
		runner.WithImage(imageURL),
		runner.WithHost(transport.LocalhostIPv4),
		runner.WithTargetHost(transport.LocalhostIPv4),
		runner.WithTransportAndPorts(transportType, 0 /* proxyPort */, 0 /* targetPort */),
		runner.WithPermissionProfileNameOrPath(permissionProfileName(imageMetadata)),
		runner.WithGroup("default"),
		runner.WithRegistrySourceURLs(regAPIURL, regURL),
		runner.WithRegistryServerName(regServerName),
		// Network isolation is the secure default for local workloads;
		// the TUI run-from-registry flow previously omitted it and ran
		// unisolated (see issue #7232). Set it here at the call site so
		// the exported builder default stays unchanged for other callers.
		runner.WithNetworkIsolation(true),
	)
	if err != nil {
		return nil, fmt.Errorf("build run config: %w", err)
	}

	// Pull the image (for container-based servers) after the config is built.
	if err := retriever.EnforcePolicyAndPullImage(
		ctx, runConfig, serverMetadata, imageURL,
		retriever.PullMCPServerImage, 0, false,
	); err != nil {
		return nil, fmt.Errorf("pull image: %w", err)
	}

	return runConfig, nil
}
