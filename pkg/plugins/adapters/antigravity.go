// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills"
)

const (
	// antigravityManifestFile is the root manifest Antigravity requires to
	// recognize a plugin directory.
	antigravityManifestFile = "plugin.json"
	// antigravityMCPConfigFile is the root file Antigravity reads a plugin's
	// MCP servers from ({"mcpServers": {...}}).
	antigravityMCPConfigFile = "mcp_config.json"
	// claudePluginRootVar is the variable Claude Code expands to the plugin's
	// install directory. Antigravity passes it through unexpanded.
	claudePluginRootVar = "${CLAUDE_PLUGIN_ROOT}"
	// claudeMCPConfigFile is the Claude Code plugin's root MCP server file.
	claudeMCPConfigFile = ".mcp.json"
	// antigravityGeneratedFilePerm is the mode of the files ToolHive generates.
	antigravityGeneratedFilePerm = 0o644
)

// AntigravityAdapter materializes plugins for Google Antigravity (the App, the
// IDE, and the agy CLI).
//
// Antigravity loads plugins as drop-in directories from
// ~/.gemini/config/plugins/<name>/ (user scope) and
// <project>/.agents/plugins/<name>/ (project scope), enabled by default, with no
// marketplace or settings registration. It does not read the Claude Code layout
// as-is: it needs a root plugin.json, and reads MCP servers from a root
// mcp_config.json. ToolHive extracts the Claude Code tree unchanged and writes
// those two files next to it, derived from .claude-plugin/plugin.json and the
// plugin's MCP server declaration. Skills (skills/<n>/SKILL.md) and agents
// (agents/*.md) then load as-is.
//
// Commands and hooks are reported as dropped, not converted: Antigravity has
// no commands, and it reads only a root hooks.json with its own tool names, so
// a Claude hooks/hooks.json would not map faithfully. Nothing outside the
// plugin directory is touched.
//
// A plugin named "toolhive" is rejected: at project scope its directory would
// be <project>/.agents/plugins/toolhive, which is the Codex adapter's
// marketplace directory holding every Codex plugin.
type AntigravityAdapter struct {
	cm        *client.ClientManager
	installer skills.Installer
}

// NewAntigravityAdapter returns an AntigravityAdapter backed by the given
// ClientManager and a production skills.Installer.
func NewAntigravityAdapter(cm *client.ClientManager) *AntigravityAdapter {
	return &AntigravityAdapter{
		cm:        cm,
		installer: skills.NewInstaller(),
	}
}

// The generated root files must be excluded from sync's on-disk digest, so the
// optional reporter interface is asserted at compile time.
var (
	_ plugins.MaterializationAdapter = (*AntigravityAdapter)(nil)
	_ plugins.GeneratedFilesReporter = (*AntigravityAdapter)(nil)
)

var antigravitySupported = []plugins.ComponentType{
	plugins.ComponentSkills,
	plugins.ComponentAgents,
	plugins.ComponentMCP,
}

// Materialize extracts the plugin tree into the Antigravity plugins directory
// and writes the root plugin.json and mcp_config.json Antigravity loads.
func (a *AntigravityAdapter) Materialize(_ context.Context, req plugins.MaterializeRequest) (*plugins.MaterializeResult, error) {
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if err != nil {
		return nil, err
	}

	if _, err := a.installer.ExtractPlugin(req.LayerData, pluginDir, true); err != nil {
		return nil, fmt.Errorf("extracting plugin: %w", err)
	}

	if err := writeAntigravityFiles(pluginDir, req.Name); err != nil {
		return nil, err
	}

	return &plugins.MaterializeResult{
		InstalledComponents:  antigravitySupported,
		DroppedComponents:    droppedComponents(req.Components, antigravitySupported),
		InstallPath:          pluginDir,
		ProjectScopeDegraded: false,
	}, nil
}

// Dematerialize removes the plugin directory. A missing directory is not an
// error. The reserved "toolhive" name is never deleted: Materialize rejects it,
// so no Antigravity install by that name exists, and at project scope the path
// is the Codex marketplace directory.
func (a *AntigravityAdapter) Dematerialize(_ context.Context, req plugins.DematerializeRequest) error {
	if req.Name == marketplaceName {
		return nil
	}
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if err != nil {
		return err
	}
	if err := a.installer.Remove(pluginDir); err != nil {
		return fmt.Errorf("removing plugin directory: %w", err)
	}
	// Best-effort empty-parent cleanup.
	cleanupAfterRemove(pluginDir, req.Scope, req.ProjectRoot, a.cm.HomeDir())
	return nil
}

// EnsureRegistered regenerates the root plugin.json and mcp_config.json from
// the extracted tree. Antigravity has no external registration, so this is all
// a restored snapshot needs to be loadable. Idempotent.
func (a *AntigravityAdapter) EnsureRegistered(_ context.Context, req plugins.DematerializeRequest) error {
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if err != nil {
		return err
	}
	return writeAntigravityFiles(pluginDir, req.Name)
}

// Health reports whether the plugin directory and its root plugin.json exist.
func (a *AntigravityAdapter) Health(_ context.Context, req plugins.DematerializeRequest) error {
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if err != nil {
		return err
	}
	if _, err := os.Stat(pluginDir); err != nil {
		return fmt.Errorf("plugin directory missing: %w", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, antigravityManifestFile)); err != nil {
		return fmt.Errorf("antigravity %s missing: %w", antigravityManifestFile, err)
	}
	return nil
}

// SupportedComponents returns the component types Antigravity loads.
func (*AntigravityAdapter) SupportedComponents() []plugins.ComponentType {
	return antigravitySupported
}

// ScopeSupport returns no degradation: Antigravity loads plugins from both the
// user and the workspace plugins directory.
func (*AntigravityAdapter) ScopeSupport() plugins.ScopeSupport {
	return plugins.ScopeSupport{DegradesOnProjectScope: false}
}

// GeneratedFiles returns the root files the adapter writes on top of the
// extracted layer, so sync does not count them as drift.
func (*AntigravityAdapter) GeneratedFiles() []string {
	return []string{antigravityManifestFile, antigravityMCPConfigFile}
}

// pluginDir rejects the reserved name and resolves the plugin directory.
func (a *AntigravityAdapter) pluginDir(name string, scope plugins.Scope, projectRoot string) (string, error) {
	if name == marketplaceName {
		return "", httperr.WithCode(
			fmt.Errorf("plugin name %q is reserved for Antigravity: it collides with the Codex marketplace directory", name),
			http.StatusBadRequest,
		)
	}
	dir, err := a.cm.GetPluginPath(client.Antigravity, name, scope, projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolving plugin path: %w", err)
	}
	return dir, nil
}

// antigravityManifest is the subset of Antigravity's root plugin.json that
// ToolHive derives from the Claude Code manifest. Author is a plain string.
type antigravityManifest struct {
	Name        string   `json:"name"`
	Version     string   `json:"version,omitempty"`
	Description string   `json:"description,omitempty"`
	Author      string   `json:"author,omitempty"`
	License     string   `json:"license,omitempty"`
	Keywords    []string `json:"keywords,omitempty"`
	Homepage    string   `json:"homepage,omitempty"`
}

// writeAntigravityFiles writes the root plugin.json and, when the plugin
// declares MCP servers, the root mcp_config.json into pluginDir. A stale
// mcp_config.json is removed when the plugin declares none. Both files
// overwrite any same-named file shipped by the plugin.
func writeAntigravityFiles(pluginDir, name string) error {
	manifest, err := plugins.ParsePluginManifest(pluginDir)
	if err != nil {
		return fmt.Errorf("reading plugin manifest: %w", err)
	}

	data, err := json.MarshalIndent(antigravityManifest{
		Name:        name,
		Version:     manifest.Version,
		Description: manifest.Description,
		Author:      manifest.Author.Name,
		License:     manifest.License,
		Keywords:    manifest.Keywords,
		Homepage:    manifest.Homepage,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", antigravityManifestFile, err)
	}
	if err := writeAntigravityFile(pluginDir, antigravityManifestFile, data); err != nil {
		return err
	}

	servers, err := antigravityMCPServers(pluginDir, manifest.McpServers)
	if err != nil {
		return err
	}
	if servers == nil {
		mcpPath := filepath.Join(pluginDir, antigravityMCPConfigFile)
		if err := os.Remove(mcpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing stale %s: %w", antigravityMCPConfigFile, err)
		}
		return nil
	}
	servers, err = expandPluginRoot(servers, pluginDir)
	if err != nil {
		return err
	}
	data, err = json.MarshalIndent(map[string]json.RawMessage{"mcpServers": servers}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", antigravityMCPConfigFile, err)
	}
	return writeAntigravityFile(pluginDir, antigravityMCPConfigFile, data)
}

// writeAntigravityFile atomically writes a generated file at the plugin root.
func writeAntigravityFile(pluginDir, rel string, data []byte) error {
	if err := fileutils.WriteContainedFile(
		filepath.Clean(pluginDir), rel, data, skills.DirPermissions, antigravityGeneratedFilePerm,
	); err != nil {
		return fmt.Errorf("writing antigravity %s: %w", rel, err)
	}
	return nil
}

// antigravityMCPServers returns the plugin's MCP server map, or nil when it
// declares none. A root .mcp.json wins; otherwise the manifest's mcpServers is
// used when it is an inline object or a path (relative to the plugin root) to
// a file shaped like .mcp.json. Entries are copied verbatim: Antigravity reads
// the same entry shape and ignores fields it does not know, such as "type".
func antigravityMCPServers(pluginDir string, manifestServers json.RawMessage) (json.RawMessage, error) {
	root, err := os.OpenRoot(pluginDir)
	if err != nil {
		return nil, fmt.Errorf("opening plugin directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	servers, err := mcpServersFromFile(root, claudeMCPConfigFile)
	if err != nil || servers != nil {
		return servers, err
	}

	var inline map[string]json.RawMessage
	if json.Unmarshal(manifestServers, &inline) == nil && len(inline) > 0 {
		return manifestServers, nil
	}
	var path string
	if json.Unmarshal(manifestServers, &path) == nil && path != "" {
		// os.Root rejects paths and symlinks that escape the plugin directory.
		servers, err := mcpServersFromFile(root, filepath.FromSlash(path))
		if err != nil {
			return nil, err
		}
		if servers == nil {
			return nil, fmt.Errorf("mcpServers file %q declared in the plugin manifest does not exist", path)
		}
		return servers, nil
	}
	return nil, nil
}

// mcpServersFromFile reads rel inside root and returns its non-empty
// "mcpServers" object, or nil when the file is missing or declares no servers.
func mcpServersFromFile(root *os.Root, rel string) (json.RawMessage, error) {
	data, err := root.ReadFile(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", rel, err)
	}
	var doc struct {
		McpServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", rel, err)
	}
	if len(doc.McpServers) == 0 {
		return nil, nil
	}
	servers, err := json.Marshal(doc.McpServers)
	if err != nil {
		return nil, fmt.Errorf("marshaling mcpServers from %s: %w", rel, err)
	}
	return servers, nil
}

// expandPluginRoot replaces ${CLAUDE_PLUGIN_ROOT} in the MCP server entries
// with pluginDir, so stdio servers that run a script bundled with the plugin
// still find it: Antigravity does not expand the variable. The path is
// JSON-escaped before substitution, so the result stays valid JSON.
func expandPluginRoot(servers json.RawMessage, pluginDir string) (json.RawMessage, error) {
	if !strings.Contains(string(servers), claudePluginRootVar) {
		return servers, nil
	}
	quoted, err := json.Marshal(pluginDir)
	if err != nil {
		return nil, fmt.Errorf("encoding plugin directory: %w", err)
	}
	escaped := string(quoted[1 : len(quoted)-1])
	return json.RawMessage(strings.ReplaceAll(string(servers), claudePluginRootVar, escaped)), nil
}
