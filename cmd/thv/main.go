// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package main is the entry point for the ToolHive CLI.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/adrg/xdg"
	"github.com/spf13/viper"

	"github.com/stacklok/toolhive-core/logging"
	"github.com/stacklok/toolhive/cmd/thv/app"
	_ "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore" // registers Redis auth server storage
	"github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin" // registers runtimes
	"github.com/stacklok/toolhive/pkg/lockfile"
	"github.com/stacklok/toolhive/pkg/migration"
	"github.com/stacklok/toolhive/pkg/registry"
	_ "github.com/stacklok/toolhive/pkg/secrets/clients" // registers 1Password
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
	_ "github.com/stacklok/toolhive/pkg/vmcp/discovery/environment" // registers runtime workload discovery
	_ "github.com/stacklok/toolhive/pkg/vmcp/optimizer/sqlitestore" // registers the optimizer tool store
	_ "github.com/stacklok/toolhive/pkg/vmcp/server/redisstorage"   // registers Redis session storage
)

func main() {
	// Bind TOOLHIVE_DEBUG env var early, before logger initialization.
	// This must happen before viper.GetBool("debug") so the env var
	// is available when configuring the log level.
	if err := viper.BindEnv("debug", "TOOLHIVE_DEBUG"); err != nil {
		slog.Error("failed to bind TOOLHIVE_DEBUG env var", "error", err)
	}

	// Initialize the logger
	var opts []logging.Option
	if viper.GetBool("debug") {
		opts = append(opts, logging.WithLevel(slog.LevelDebug))
	}
	l := logging.New(opts...)
	slog.SetDefault(l)

	// Setup signal handling for graceful cleanup
	ctx := setupSignalHandler()

	// Let usage metrics recognize servers from the built-in registry
	usagemetrics.SetCatalogLookup(registry.IsEmbeddedCatalogServer)

	// Clean up stale lock files on startup
	cleanupStaleLockFiles()

	// Check if container runtime is available early, but skip for informational commands
	if !app.IsInformationalCommand(os.Args) {
		if err := container.CheckRuntimeAvailable(); err != nil {
			failPendingDetachedImport()
			slog.Error(err.Error())
			os.Exit(1)
		}
	}

	// Skip migrations for informational commands that don't need container runtime
	if !app.IsInformationalCommand(os.Args) {
		// Check and perform telemetry config migration if needed
		// Converts telemetry_config.samplingRate from float64 to string in run configs
		migration.CheckAndPerformTelemetryConfigMigration()

		// Check and perform middleware telemetry migration if needed
		// Ensures middleware-based telemetry configs are properly migrated
		migration.CheckAndPerformMiddlewareTelemetryMigration()

		// Check and perform secret scope migration if needed
		// Renames bare system keys (BEARER_TOKEN_, REGISTRY_OAUTH_, etc.) to __thv_<scope>_ namespace
		migration.CheckAndPerformSecretScopeMigration()

		// Check and perform Roo Code client migration if needed
		// Removes registrations of the no longer supported roo-code client from groups and config
		migration.CheckAndPerformRooCodeClientMigration()

		// Ensure the default group exists on fresh installs so that commands
		// which default to --group default (e.g. run, list) work without the
		// user having to create the group manually.
		if err := migration.EnsureDefaultGroupExists(); err != nil {
			failPendingDetachedImport()
			slog.Error("failed to ensure default group exists", "error", err)
			os.Exit(1)
		}
	}

	cmd := app.NewRootCmd(!app.IsCompletionCommand(os.Args))

	// Skip update check for completion command or if we are running in kubernetes
	if err := cmd.ExecuteContext(ctx); err != nil {
		failPendingDetachedImport()
		// Clean up any remaining lock files on error exit
		lockfile.CleanupAllLocks()
		os.Exit(app.ExitCodeFromError(err))
	}

	// Clean up lock files on normal exit
	lockfile.CleanupAllLocks()
}

// failPendingDetachedImport rolls back an unclaimed detached --from-config
// import attempt when the spawned child process exits with an error before
// restartSingleWorkload takes ownership of the attempt.
func failPendingDetachedImport() {
	attemptID := os.Getenv(importtx.AttemptEnv)
	workloadName := os.Getenv(importtx.WorkloadEnv)
	if attemptID == "" || workloadName == "" {
		return
	}
	_ = os.Unsetenv(importtx.AttemptEnv)
	_ = os.Unsetenv(importtx.WorkloadEnv)
	_ = importtx.Rollback(workloadName, attemptID)
}

// setupSignalHandler configures signal handling so the first termination signal
// cancels active operations (letting lock holders finish rollback and release
// their own locks cleanly before main's final CleanupAllLocks). Stopping signal
// notification after the first signal lets a second Ctrl-C terminate
// immediately via the OS default handler.
func setupSignalHandler() context.Context {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)

	ctx, cancel := context.WithCancel(context.Background()) //nolint:gosec // G118 - cancel called in signal handler goroutine
	go func() {
		<-sigCh
		signal.Stop(sigCh)
		slog.Debug("received signal, cancelling active operations")
		cancel()
	}()

	return ctx
}

// cleanupStaleLockFiles removes stale lock files from known directories on startup
func cleanupStaleLockFiles() {
	// Common directories where lock files are created
	var directories []string

	// Config directory
	if configDir, err := xdg.ConfigFile("toolhive"); err == nil {
		directories = append(directories, configDir)
	}

	// Data directory (for statuses and updates)
	if dataDir, err := xdg.DataFile("toolhive"); err == nil {
		directories = append(directories, dataDir)

		// Specific subdirectories
		if statusDir, err := xdg.DataFile("toolhive/statuses"); err == nil {
			directories = append(directories, statusDir)
		}
	}

	// Clean up lock files older than 5 minutes (should be safe for most operations)
	lockfile.CleanupStaleLocks(directories, 5*time.Minute)
}
