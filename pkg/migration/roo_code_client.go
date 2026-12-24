// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package migration

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/groups"
)

// rooCodeClientName is the persisted name of the removed Roo Code client.
// The client integration no longer exists, but the name is still needed here
// to find and purge registrations written by earlier versions.
const rooCodeClientName = "roo-code"

// rooCodeClientMigrationOnce ensures the Roo Code client migration only runs once
var rooCodeClientMigrationOnce sync.Once

// CheckAndPerformRooCodeClientMigration checks if the Roo Code client migration is needed and performs it.
// This migration removes registrations of the no longer supported Roo Code client from all groups
// and from the global config. It is a no-op in Kubernetes environments, where client registrations
// are not stored locally.
func CheckAndPerformRooCodeClientMigration() {
	if runtime.IsKubernetesRuntime() {
		return
	}

	rooCodeClientMigrationOnce.Do(func() {
		// Check if migration was already performed
		provider := config.NewDefaultProvider()
		if provider.GetConfig().RooCodeClientMigration {
			slog.Debug("Roo Code client migration already completed, skipping")
			return
		}

		groupManager, err := groups.NewManager()
		if err != nil {
			slog.Error("failed to create group manager for Roo Code client migration", "error", err)
			return
		}

		if err := removeRooCodeRegistrations(context.Background(), groupManager, provider); err != nil {
			slog.Error("failed to perform Roo Code client migration", "error", err)
			return
		}

		// The config was cached before the migration ran, so drop the cached copy.
		// Otherwise a long-running process keeps using the stale registration.
		config.ResetSingleton()
	})
}

// removeRooCodeRegistrations removes the Roo Code client from every group, then removes it from the
// global config and marks the migration as completed in a single config update. The config is left
// untouched if the group cleanup fails, so that the migration is retried on the next startup.
func removeRooCodeRegistrations(ctx context.Context, groupManager groups.Manager, provider config.Provider) error {
	allGroups, err := groupManager.List(ctx)
	if err != nil {
		return fmt.Errorf("failed to list groups: %w", err)
	}

	var groupNames []string
	for _, group := range allGroups {
		if slices.Contains(group.RegisteredClients, rooCodeClientName) {
			groupNames = append(groupNames, group.Name)
		}
	}

	if len(groupNames) > 0 {
		if err := groupManager.UnregisterClients(ctx, groupNames, []string{rooCodeClientName}); err != nil {
			return fmt.Errorf("failed to unregister client from groups: %w", err)
		}
	}

	if err := provider.UpdateConfig(func(c *config.Config) error {
		c.Clients.RegisteredClients = slices.DeleteFunc(c.Clients.RegisteredClients, func(name string) bool {
			return name == rooCodeClientName
		})
		c.RooCodeClientMigration = true
		return nil
	}); err != nil {
		return fmt.Errorf("failed to update config: %w", err)
	}

	return nil
}
