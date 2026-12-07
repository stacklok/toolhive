// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package lister lists ToolHive workloads without linking the workload
// manager. Embedders link a runtime by importing `pkg/container/docker` or
// `pkg/container/builtin`.
package lister

import (
	"context"
	"fmt"
	"log/slog"

	ct "github.com/stacklok/toolhive/pkg/container"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/state"
	transporttypes "github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
	"github.com/stacklok/toolhive/pkg/workloads/types"
)

// Lister lists container and remote workloads.
type Lister struct {
	statuses      statuses.StatusManager
	loadRunConfig RunConfigLoader
}

// Option configures a Lister.
type Option func(*Lister)

// WithRunConfigLoader replaces how remote workload configurations are loaded.
func WithRunConfigLoader(load RunConfigLoader) Option {
	return func(l *Lister) {
		l.loadRunConfig = load
	}
}

// New creates a Lister using the detected container runtime.
func New(ctx context.Context, opts ...Option) (*Lister, error) {
	runtime, err := ct.NewFactory().Create(ctx)
	if err != nil {
		return nil, err
	}
	return NewFromRuntime(runtime, opts...)
}

// NewFromRuntime creates a Lister from an existing runtime.
func NewFromRuntime(runtime rt.Runtime, opts ...Option) (*Lister, error) {
	statusManager, err := statuses.NewStatusManager(runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create status manager: %w", err)
	}
	return NewFromStatusManager(statusManager, opts...), nil
}

// NewFromStatusManager creates a Lister from an existing status manager.
func NewFromStatusManager(statusManager statuses.StatusManager, opts ...Option) *Lister {
	l := &Lister{
		statuses:      statusManager,
		loadRunConfig: loadRunConfig,
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// ListWorkloads lists container workloads and remote workloads from the state
// store. Unless listAll is set, it only returns running workloads, and remote
// workloads that are retrying authentication, unauthenticated, or unhealthy.
// labelFilters use the key=value format.
func (l *Lister) ListWorkloads(
	ctx context.Context,
	listAll bool,
	labelFilters ...string,
) ([]core.Workload, error) {
	containerWorkloads, err := l.statuses.ListWorkloads(ctx, listAll, labelFilters)
	if err != nil {
		return nil, err
	}

	remoteWorkloads, err := l.listRemoteWorkloads(ctx, listAll, labelFilters)
	if err != nil {
		slog.Warn("failed to get remote workloads from state", "error", err)
		return containerWorkloads, nil
	}
	return append(containerWorkloads, remoteWorkloads...), nil
}

func (l *Lister) listRemoteWorkloads(
	ctx context.Context,
	listAll bool,
	labelFilters []string,
) ([]core.Workload, error) {
	store, err := state.NewRunConfigStore(state.DefaultAppName)
	if err != nil {
		return nil, fmt.Errorf("failed to create state store: %w", err)
	}

	configNames, err := store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list configurations: %w", err)
	}

	parsedFilters, err := types.ParseLabelFilters(labelFilters)
	if err != nil {
		return nil, fmt.Errorf("failed to parse label filters: %w", err)
	}

	var remoteWorkloads []core.Workload
	for _, name := range configNames {
		runConfig, err := l.loadRunConfig(ctx, name)
		if err != nil {
			slog.Warn("failed to load state", "workload", name, "error", err)
			continue
		}
		if runConfig.RemoteURL == "" {
			continue
		}

		workloadStatus, err := l.statuses.GetWorkload(ctx, name)
		if err != nil {
			slog.Warn("failed to get status for remote workload", "workload", name, "error", err)
			continue
		}

		// AuthRetrying, Unhealthy, and Unauthenticated remote workloads keep
		// their proxy running and stay registered in MCP clients, so they are
		// surfaced in default `thv list` (listAll=false) to match what clients
		// still target. Unhealthy remote workloads recover without user
		// intervention; unauthenticated ones need re-authentication, which the
		// user can only do if the workload is visible.
		if !listAll &&
			workloadStatus.Status != rt.WorkloadStatusRunning &&
			workloadStatus.Status != rt.WorkloadStatusAuthRetrying &&
			workloadStatus.Status != rt.WorkloadStatusUnhealthy &&
			workloadStatus.Status != rt.WorkloadStatusUnauthenticated {
			continue
		}

		workload := remoteWorkload(name, runConfig, workloadStatus)
		if types.MatchesLabelFilters(workload.Labels, parsedFilters) {
			remoteWorkloads = append(remoteWorkloads, workload)
		}
	}
	return remoteWorkloads, nil
}

func remoteWorkload(name string, runConfig RunConfig, status core.Workload) core.Workload {
	proxyURL := ""
	if runConfig.Port > 0 {
		proxyURL = transporttypes.GenerateMCPServerURL(
			runConfig.Transport.String(),
			string(runConfig.ProxyMode),
			transporttypes.LocalhostIPv4,
			runConfig.Port,
			name,
			runConfig.RemoteURL,
		)
	}
	proxyMode := types.GetEffectiveProxyMode(runConfig.Transport, string(runConfig.ProxyMode))
	return core.Workload{
		Name:          name,
		Package:       "remote",
		Status:        status.Status,
		StatusContext: status.StatusContext,
		URL:           proxyURL,
		Port:          runConfig.Port,
		TransportType: runConfig.Transport,
		ProxyMode:     proxyMode,
		Group:         runConfig.Group,
		CreatedAt:     status.CreatedAt,
		Labels:        runConfig.ContainerLabels,
		Remote:        true,
	}
}
