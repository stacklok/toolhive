// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/adrg/xdg"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/lockfile"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
)

// configLockTimeout matches the timeout config.UpdateConfigAtPath waits for
// the config lock.
const configLockTimeout = time.Second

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

// usageMetricsEnabled reports whether usage metrics may be sent. It is called
// before every report, so `thv config usage-metrics disable` takes effect on a
// running server.
//
// The opt-out is read from the same config source as the rest of the server.
// When a build registers its own provider with config.RegisterProviderFactory,
// that provider decides, as it does for tool-call metrics. With the default
// provider the file is read directly by disabledInConfigFile, because the
// default provider's GetConfig can create the file or write migrations.
func usageMetricsEnabled() bool {
	path := filepath.Join(xdg.ConfigHome, "toolhive", "config.yaml")
	return usagemetrics.ShouldEnableMetrics(configDisablesUsageMetrics(config.NewProvider(), path))
}

// configDisablesUsageMetrics reports whether the config opts out of usage
// metrics. A provider other than the default one is asked directly; for the
// default provider the file at path is read by disabledInConfigFile.
func configDisablesUsageMetrics(provider config.Provider, path string) bool {
	if _, isDefault := provider.(*config.DefaultProvider); isDefault {
		return disabledInConfigFile(path)
	}
	cfg := provider.GetConfig()
	// A provider without a config cannot rule out an opt-out.
	return cfg == nil || cfg.DisableUsageMetrics
}

// disabledInConfigFile reports whether the thv config file at path opts out of
// usage metrics. Unlike config.LoadOrCreateConfig it never creates a missing
// file or writes migrations back.
//
// The file is read while holding the same lock file config.UpdateConfigAtPath
// holds while writing, because a save truncates the file before writing it and
// an unlocked read could see an empty or partial file that parses without the
// opt-out. A missing file sets no opt-out. A file that cannot be locked, read
// or parsed, or that is empty, counts as an opt-out, because the user's choice
// cannot be ruled out; the next hourly check reads it again.
func disabledInConfigFile(path string) bool {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false
	}

	data, err := readConfigLocked(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		slog.Debug("unable to read config, not sending usage inventory", "error", err)
		return true
	}
	if len(bytes.TrimSpace(data)) == 0 {
		slog.Debug("config is empty, not sending usage inventory")
		return true
	}
	var cfg config.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		slog.Debug("unable to parse config, not sending usage inventory", "error", err)
		return true
	}
	return cfg.DisableUsageMetrics
}

// readConfigLocked reads the config file at path under the lock that
// config.UpdateConfigAtPath takes, using the same lock file, timeout and
// release, so a read never overlaps a write.
func readConfigLocked(path string) ([]byte, error) {
	lockPath := path + ".lock"
	ctx, cancel := context.WithTimeout(context.Background(), configLockTimeout)
	defer cancel()

	// AcquireTrackedLock registers the lock for cleanup only once it is held,
	// so a timeout leaves nothing registered that another writer still holds.
	fileLock, locked, err := lockfile.AcquireTrackedLock(ctx, lockPath, 100*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("failed to acquire config lock: %w", err)
	}
	if !locked {
		return nil, fmt.Errorf("failed to acquire config lock: timeout after %v", configLockTimeout)
	}
	defer lockfile.ReleaseTrackedLock(lockPath, fileLock)

	// #nosec G304: path is the fixed thv config location.
	return os.ReadFile(path)
}
