// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/stacklok/toolhive/pkg/plugins"
)

var (
	aiPluginBuildTag   string
	aiPluginBuildForce bool
)

var aiPluginBuildCmd = &cobra.Command{
	Use:   "build [path]",
	Short: "Build an AI-tool plugin into a local OCI artifact",
	Long: `Build a plugin from a local directory into an OCI artifact that can be pushed to a registry.

Bare tags (e.g. --tag v1.0.0) are automatically scoped to <plugin-name>:<tag>.
Local references (name:tag, org/name[:tag]) and registry-qualified references
(ghcr.io/org/name[:tag]) are also accepted; omitting --tag defaults to
<plugin-name>:latest.

On success, prints the OCI reference of the built artifact to stdout.`,
	Args: cobra.ExactArgs(1),
	ValidArgsFunction: func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveFilterDirs
	},
	RunE: aiPluginBuildCmdFunc,
}

func init() {
	aiPluginCmd.AddCommand(aiPluginBuildCmd)

	aiPluginBuildCmd.Flags().StringVarP(
		&aiPluginBuildTag,
		"tag",
		"t",
		"",
		"Tag or OCI reference (e.g. v1.0.0, my-plugin:v1.0.0, ghcr.io/org/my-plugin:v1.0.0); bare tags are scoped to <name>:<tag>",
	)
	aiPluginBuildCmd.Flags().BoolVar(
		&aiPluginBuildForce,
		"force",
		false,
		"Overwrite an existing local tag even if it belongs to a different plugin",
	)
}

func aiPluginBuildCmdFunc(cmd *cobra.Command, args []string) error {
	absPath, err := filepath.Abs(args[0])
	if err != nil {
		return fmt.Errorf("failed to resolve path: %w", err)
	}

	c := newAIPluginClient(cmd.Context())

	result, err := c.Build(cmd.Context(), plugins.BuildOptions{
		Path:  absPath,
		Tag:   aiPluginBuildTag,
		Force: aiPluginBuildForce,
	})
	if err != nil {
		return formatAIPluginError("build plugin", err)
	}

	fmt.Println(result.Reference)
	return nil
}
