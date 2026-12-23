// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/workloads"
)

var rmCmd = &cobra.Command{
	Use:   "rm [workload-name...]",
	Short: "Remove one or more MCP servers",
	Long: `Remove one or more MCP servers managed by ToolHive. 
Examples:
  # Remove a single MCP server
  thv rm fetch

  # Remove multiple MCP servers
  thv rm fetch github slack

  # Remove all workloads
  thv rm --all

  # Remove all workloads in a group
  thv rm --group production`,
	Args:              validateRmArgs,
	RunE:              rmCmdFunc,
	ValidArgsFunction: completeMCPServerNames,
}

var (
	rmAll   bool
	rmGroup string
)

func init() {
	AddAllFlag(rmCmd, &rmAll, false, "Delete all workloads")
	AddGroupFlag(rmCmd, &rmGroup, true)

	// Mark the flags as mutually exclusive
	rmCmd.MarkFlagsMutuallyExclusive("all", "group")

	rmCmd.PreRunE = validateGroupFlag()
}

// validateRmArgs validates the arguments for the remove command
func validateRmArgs(cmd *cobra.Command, args []string) error {
	// Check if --all or --group flags are set
	all, _ := cmd.Flags().GetBool("all")
	group, _ := cmd.Flags().GetString("group")

	if all || group != "" {
		// If --all or --group is set, no arguments should be provided
		if len(args) > 0 {
			return fmt.Errorf(
				"no arguments should be provided when --all or --group flag is set. " +
					"Hint: remove the workload names or remove the flag")
		}
	} else {
		// If neither --all nor --group is set, at least one argument should be provided
		if len(args) < 1 {
			return fmt.Errorf(
				"at least one workload name must be provided. " +
					"Hint: use 'thv list' to see available workloads, or use --all to remove all")
		}
	}

	return nil
}

//nolint:gocyclo // This function is complex but manageable
func rmCmdFunc(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	if rmAll {
		return deleteAllWorkloads(ctx)
	}

	if rmGroup != "" {
		return deleteAllWorkloadsInGroup(ctx, rmGroup)
	}

	// Delete specified workloads
	workloadNames := args
	// Create workload manager.
	manager, err := workloads.NewManager(ctx)
	if err != nil {
		return fmt.Errorf("failed to create workload manager: %w", err)
	}
	// Delete workloads.
	complete, err := manager.DeleteWorkloads(ctx, workloadNames)
	if err != nil {
		return fmt.Errorf("failed to delete workloads: %w", err)
	}

	// Wait for the deletion to complete
	if err := complete(); err != nil {
		return fmt.Errorf("failed to delete workloads: %w", err)
	}

	return nil
}

func deleteAllWorkloads(ctx context.Context) error {

	workloadManager, err := workloads.NewManager(ctx)
	if err != nil {
		return fmt.Errorf("failed to create workload manager: %w", err)
	}

	// List all workloads
	workloadList, err := workloadManager.ListWorkloads(ctx, true) // true = all workloads
	if err != nil {
		return fmt.Errorf("failed to list workloads: %w", err)
	}

	// Extract workload names
	var workloadNames []string
	for _, workload := range workloadList {
		workloadNames = append(workloadNames, workload.Name)
	}

	if len(workloadNames) == 0 {
		fmt.Println("No running workloads to delete")
		return nil
	}

	workloadNames, skipped := filterWorkloadsForBulkOp(ctx, workloadManager, workloadNames, "delete")
	if len(workloadNames) == 0 {
		if skipped > 0 {
			fmt.Println("No workloads managed by the active runtime to delete")
		}
		return nil
	}

	// Delete all workloads
	complete, err := workloadManager.DeleteWorkloads(ctx, workloadNames)
	if err != nil {
		return fmt.Errorf("failed to delete all workloads: %w", err)
	}

	// Wait for the deletion to complete
	if err := complete(); err != nil {
		return fmt.Errorf("failed to delete all workloads: %w", err)
	}

	return nil
}

func deleteAllWorkloadsInGroup(ctx context.Context, groupName string) error {
	// Create group manager
	groupManager, err := groups.NewManager()
	if err != nil {
		return fmt.Errorf("failed to create group manager: %w", err)
	}

	// Check if group exists
	exists, err := groupManager.Exists(ctx, groupName)
	if err != nil {
		return fmt.Errorf("failed to check if group exists: %w", err)
	}
	if !exists {
		return fmt.Errorf("group '%s' does not exist. Hint: use 'thv group list' to see available groups", groupName)
	}

	// Create workload manager
	workloadManager, err := workloads.NewManager(ctx)
	if err != nil {
		return fmt.Errorf("failed to create workload manager: %w", err)
	}

	// Get all workloads in the group
	groupWorkloads, err := workloadManager.ListWorkloadsInGroup(ctx, groupName)
	if err != nil {
		return fmt.Errorf("failed to list workloads in group: %w", err)
	}

	if len(groupWorkloads) == 0 {
		fmt.Printf("No workloads found in group '%s'\n", groupName)
		return nil
	}

	groupWorkloads, skipped := filterWorkloadsForBulkOp(ctx, workloadManager, groupWorkloads, "delete")
	if len(groupWorkloads) == 0 {
		if skipped > 0 {
			fmt.Printf("No workloads managed by the active runtime found in group '%s'\n", groupName)
		}
		return nil
	}

	// Delete all workloads in the group
	complete, err := workloadManager.DeleteWorkloads(ctx, groupWorkloads)
	if err != nil {
		return fmt.Errorf("failed to delete workloads in group: %w", err)
	}

	// Wait for the deletion to complete
	if err := complete(); err != nil {
		return fmt.Errorf("failed to delete workloads in group: %w", err)
	}

	return nil
}

// filterWorkloadsForBulkOp scopes implicit bulk CLI operations (--all / --group)
// to workloads manageable by the active runtime and reports any skipped
// workloads managed by another runtime or backed by an unreadable config.
func filterWorkloadsForBulkOp(
	ctx context.Context,
	manager workloads.Manager,
	names []string,
	action string,
) ([]string, int) {
	included, skipped := workloads.FilterWorkloadsForActiveRuntime(ctx, manager, names)
	for _, s := range skipped {
		if s.Err != nil {
			fmt.Fprintf(
				os.Stderr,
				"Skipping workload %q (%s): unreadable saved configuration (%v)\n",
				s.Name, action, s.Err,
			)
			continue
		}
		fmt.Fprintf(
			os.Stderr,
			"Skipping workload %q (%s): managed by the %q runtime (re-run with TOOLHIVE_RUNTIME=%s)\n",
			s.Name, action, s.Runtime, s.Runtime,
		)
	}
	return included, len(skipped)
}
