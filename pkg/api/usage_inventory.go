// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/adrg/xdg"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
)

// inventorySnapshot returns a function that counts the skills and plugins the
// given services have installed. Only installs in the installed state count;
// pending and failed installs are left out.
func inventorySnapshot(
	skillSvc skills.SkillService,
	pluginSvc plugins.PluginService,
) func(context.Context) (usagemetrics.Inventory, error) {
	return func(ctx context.Context) (usagemetrics.Inventory, error) {
		installedSkills, err := skillSvc.List(ctx, skills.ListOptions{})
		if err != nil {
			return usagemetrics.Inventory{}, fmt.Errorf("listing skills: %w", err)
		}
		installedPlugins, err := pluginSvc.List(ctx, plugins.ListOptions{})
		if err != nil {
			return usagemetrics.Inventory{}, fmt.Errorf("listing plugins: %w", err)
		}

		inv := usagemetrics.Inventory{
			SkillsByClient:  make(map[string]int64),
			PluginsByClient: make(map[string]int64),
		}
		for _, sk := range installedSkills {
			if sk.Status != skills.InstallStatusInstalled {
				continue
			}
			inv.Skills++
			countClients(inv.SkillsByClient, sk.Clients)
		}
		for _, pl := range installedPlugins {
			if pl.Status != plugins.InstallStatusInstalled {
				continue
			}
			inv.Plugins++
			countClients(inv.PluginsByClient, pl.Clients)
		}
		return inv, nil
	}
}

// countClients adds one to counts for each distinct client of a single install.
// A client ToolHive does not know is counted as "other", so no free-form value
// is ever reported.
func countClients(counts map[string]int64, clients []string) {
	seen := make(map[string]struct{}, len(clients))
	for _, c := range clients {
		if !client.IsValidClient(c) {
			c = usagemetrics.ValueOther
		}
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		counts[c]++
	}
}

// usageMetricsEnabled reports whether usage metrics may be sent. It reads the
// config file on every call, so `thv config usage-metrics disable` takes effect
// on a running server.
func usageMetricsEnabled() bool {
	path := filepath.Join(xdg.ConfigHome, "toolhive", "config.yaml")
	return usagemetrics.ShouldEnableMetrics(disabledInConfigFile(path))
}

// disabledInConfigFile reports whether the thv config file at path opts out of
// usage metrics. It only reads the file: unlike config.LoadOrCreateConfig it
// never creates a missing file or writes migrations back, so a background
// check cannot race a concurrent `thv config` write. A missing file sets no
// opt-out. A file that cannot be read or parsed counts as an opt-out, because
// the user's choice cannot be ruled out.
func disabledInConfigFile(path string) bool {
	// #nosec G304: path is the fixed thv config location.
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		slog.Debug("unable to read config, not sending usage inventory", "error", err)
		return true
	}
	var cfg config.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		slog.Debug("unable to parse config, not sending usage inventory", "error", err)
		return true
	}
	return cfg.DisableUsageMetrics
}
