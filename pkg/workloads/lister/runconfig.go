// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package lister

import (
	"context"
	"io"
	"log/slog"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// RunConfig holds the fields of a saved `runner.RunConfig` that listing reads.
// The JSON names must match `runner.RunConfig`.
type RunConfig struct {
	Host            string              `json:"host,omitempty"`
	RemoteURL       string              `json:"remote_url,omitempty"`
	Transport       types.TransportType `json:"transport"`
	ProxyMode       types.ProxyMode     `json:"proxy_mode,omitempty"`
	Port            int                 `json:"port"`
	Group           string              `json:"group,omitempty"`
	ContainerLabels map[string]string   `json:"container_labels,omitempty"`
}

// RunConfigLoader loads the named run configuration from the state store.
type RunConfigLoader func(ctx context.Context, name string) (RunConfig, error)

// storedRunConfig adds the fields `runner.ReadJSON` reads to log a dropped
// network isolation.
type storedRunConfig struct {
	RunConfig
	IsolateNetwork    bool                 `json:"isolate_network,omitempty"`
	PermissionProfile *permissions.Profile `json:"permission_profile"`
}

// loadRunConfig mirrors the read-only part of `runner.LoadState`. It does not
// migrate plaintext remote auth secrets or validate OIDC middleware, and it
// lists configs that `runner` rejects over fields listing does not read.
func loadRunConfig(ctx context.Context, name string) (RunConfig, error) {
	return state.LoadRunConfig(ctx, name, readRunConfig)
}

func readRunConfig(r io.Reader) (RunConfig, error) {
	var stored storedRunConfig
	if err := state.ReadJSON(r, &stored); err != nil {
		return RunConfig{}, err
	}
	cfg := stored.RunConfig
	if cfg.ContainerLabels == nil {
		cfg.ContainerLabels = make(map[string]string)
	}
	cfg.ProxyMode = types.EffectiveProxyMode(cfg.Transport, cfg.ProxyMode)
	logDroppedNetworkIsolation(&stored)
	return cfg, nil
}

func logDroppedNetworkIsolation(stored *storedRunConfig) {
	if !stored.IsolateNetwork {
		return
	}
	mode := ""
	if stored.PermissionProfile != nil && stored.PermissionProfile.Network != nil {
		mode = stored.PermissionProfile.Network.Mode
	}
	switch {
	case networking.IsBridgeMode(mode):
	case mode == "none":
		slog.Debug(networking.NetworkIsolationNoneRedundantMsg, "network_mode", mode)
	default:
		slog.Warn(networking.NetworkIsolationHostDroppedMsg, "network_mode", mode)
	}
}
