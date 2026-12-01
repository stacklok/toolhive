// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
// The plugin name "toolhive" is reserved by the client config and rejected by
// [client.ClientManager.GetPluginPath] with [client.ErrReservedPluginName]: at
// project scope its directory would be <project>/.agents/plugins/toolhive,
// which is the Codex adapter's marketplace directory holding every Codex
// plugin.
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
// error. A reserved name is a no-op: GetPluginPath rejects it, so no
// Antigravity install by that name exists, and at project scope the path is
// the Codex marketplace directory.
func (a *AntigravityAdapter) Dematerialize(_ context.Context, req plugins.DematerializeRequest) error {
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if errors.Is(err, client.ErrReservedPluginName) {
		return nil
	}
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

// Health reports whether the plugin directory holds exactly the generated
// files EnsureRegistered would write: plugin.json a regular file with the
// derived bytes, and mcp_config.json a regular file with the derived bytes
// when the plugin declares MCP servers, absent when it declares none. Sync
// leaves both files out of its content digest, so this is where a deleted,
// tampered, or planted mcp_config.json (whose commands Antigravity runs) is
// caught.
func (a *AntigravityAdapter) Health(_ context.Context, req plugins.DematerializeRequest) error {
	pluginDir, err := a.pluginDir(req.Name, req.Scope, req.ProjectRoot)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(pluginDir)
	if err != nil {
		return fmt.Errorf("plugin directory missing: %w", err)
	}
	defer func() { _ = root.Close() }()

	manifest, mcpConfig, err := buildAntigravityFiles(pluginDir, req.Name)
	if err != nil {
		return err
	}
	if err := checkGeneratedFile(root, antigravityManifestFile, manifest); err != nil {
		return err
	}
	if mcpConfig != nil {
		return checkGeneratedFile(root, antigravityMCPConfigFile, mcpConfig)
	}
	_, err = root.Lstat(antigravityMCPConfigFile)
	switch {
	case err == nil:
		return fmt.Errorf("antigravity %s exists but the plugin declares no MCP servers", antigravityMCPConfigFile)
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("checking antigravity %s: %w", antigravityMCPConfigFile, err)
	}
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
// extracted layer, so sync does not count them as drift. Their contents are
// verified by Health instead.
func (*AntigravityAdapter) GeneratedFiles() []string {
	return []string{antigravityManifestFile, antigravityMCPConfigFile}
}

// pluginDir resolves the plugin directory. A reserved name is a caller error
// (400); see [client.ErrReservedPluginName].
func (a *AntigravityAdapter) pluginDir(name string, scope plugins.Scope, projectRoot string) (string, error) {
	dir, err := a.cm.GetPluginPath(client.Antigravity, name, scope, projectRoot)
	if errors.Is(err, client.ErrReservedPluginName) {
		return "", httperr.WithCode(err, http.StatusBadRequest)
	}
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
	Repository  string   `json:"repository,omitempty"`
}

// writeAntigravityFiles writes the root plugin.json and, when the plugin
// declares MCP servers, the root mcp_config.json into pluginDir. A stale
// mcp_config.json is removed when the plugin declares none. Both files
// overwrite any same-named file shipped by the plugin.
func writeAntigravityFiles(pluginDir, name string) error {
	manifest, mcpConfig, err := buildAntigravityFiles(pluginDir, name)
	if err != nil {
		return err
	}
	if err := writeAntigravityFile(pluginDir, antigravityManifestFile, manifest); err != nil {
		return err
	}
	if mcpConfig == nil {
		return removeStaleMCPConfig(pluginDir)
	}
	return writeAntigravityFile(pluginDir, antigravityMCPConfigFile, mcpConfig)
}

// buildAntigravityFiles derives the contents of the root plugin.json and
// mcp_config.json from the extracted tree in pluginDir. mcpConfig is nil when
// the plugin declares no MCP servers. It reads but never writes, so Health can
// compare the on-disk files against it.
func buildAntigravityFiles(pluginDir, name string) (manifest, mcpConfig []byte, err error) {
	parsed, err := plugins.ParsePluginManifest(pluginDir)
	if err != nil {
		return nil, nil, fmt.Errorf("reading plugin manifest: %w", err)
	}

	manifest, err = json.MarshalIndent(antigravityManifest{
		Name:        name,
		Version:     parsed.Version,
		Description: parsed.Description,
		Author:      parsed.Author.Name,
		License:     parsed.License,
		Keywords:    parsed.Keywords,
		Homepage:    parsed.Homepage,
		Repository:  parsed.Repository,
	}, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling %s: %w", antigravityManifestFile, err)
	}

	servers, err := antigravityMCPServers(pluginDir, parsed.McpServers)
	if err != nil {
		return nil, nil, err
	}
	if servers == nil {
		return manifest, nil, nil
	}
	servers, err = expandPluginRoot(servers, pluginDir)
	if err != nil {
		return nil, nil, err
	}
	mcpConfig, err = json.MarshalIndent(map[string]json.RawMessage{"mcpServers": servers}, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling %s: %w", antigravityMCPConfigFile, err)
	}
	return manifest, mcpConfig, nil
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

// removeStaleMCPConfig removes a root mcp_config.json left by an earlier
// install, confined to pluginDir. A missing file is not an error.
func removeStaleMCPConfig(pluginDir string) error {
	root, err := os.OpenRoot(pluginDir)
	if err != nil {
		return fmt.Errorf("opening plugin directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(antigravityMCPConfigFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing stale %s: %w", antigravityMCPConfigFile, err)
	}
	return nil
}

// checkGeneratedFile requires rel inside root to be a regular file (not a
// symlink) holding exactly want.
func checkGeneratedFile(root *os.Root, rel string, want []byte) error {
	info, err := root.Lstat(rel)
	if err != nil {
		return fmt.Errorf("antigravity %s missing: %w", rel, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("antigravity %s is not a regular file", rel)
	}
	if info.Size() != int64(len(want)) {
		return generatedMismatch(rel)
	}
	got, err := root.ReadFile(rel)
	if err != nil {
		return fmt.Errorf("reading antigravity %s: %w", rel, err)
	}
	if !bytes.Equal(got, want) {
		return generatedMismatch(rel)
	}
	return nil
}

// generatedMismatch reports a generated file whose content differs from what
// the plugin tree derives.
func generatedMismatch(rel string) error {
	return fmt.Errorf("antigravity %s does not match the content generated from the plugin", rel)
}

// invalidMCPServers marks an MCP server declaration error as a plugin
// validation failure (422), like other manifest validation errors.
func invalidMCPServers(err error) error {
	return httperr.WithCode(err, http.StatusUnprocessableEntity)
}

// antigravityMCPServers returns the plugin's MCP server map, or nil when it
// declares none. A root .mcp.json with servers wins; otherwise the manifest's
// mcpServers is used. As in Claude Code, that is an inline object, a path, or
// an array of paths (relative to the plugin root) to files shaped like
// .mcp.json, whose servers are merged; a server name declared by more than one
// file is an error. Any other shape is an error rather than silently dropped.
// Entries are copied verbatim: Antigravity reads the same entry shape and
// ignores fields it does not know, such as "type".
func antigravityMCPServers(pluginDir string, manifestServers json.RawMessage) (json.RawMessage, error) {
	root, err := os.OpenRoot(pluginDir)
	if err != nil {
		return nil, fmt.Errorf("opening plugin directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	// The root .mcp.json is optional, so a missing file falls through.
	servers, _, err := mcpServersFromFile(root, claudeMCPConfigFile)
	if err != nil {
		return nil, err
	}
	if len(servers) > 0 {
		return marshalMCPServers(servers, claudeMCPConfigFile)
	}

	paths, err := manifestMCPServerPaths(manifestServers)
	if err != nil {
		return nil, err
	}
	if paths == nil {
		// Not a path declaration: an inline object, or nothing.
		var inline map[string]json.RawMessage
		if len(manifestServers) > 0 && json.Unmarshal(manifestServers, &inline) == nil && len(inline) > 0 {
			return manifestServers, nil
		}
		return nil, nil
	}

	merged := map[string]json.RawMessage{}
	for _, path := range paths {
		// os.Root rejects paths and symlinks that escape the plugin directory.
		fileServers, exists, err := mcpServersFromFile(root, filepath.FromSlash(path))
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, invalidMCPServers(fmt.Errorf("mcpServers file %q declared in the plugin manifest does not exist", path))
		}
		for serverName, entry := range fileServers {
			if _, dup := merged[serverName]; dup {
				return nil, invalidMCPServers(
					fmt.Errorf("MCP server %q is declared by more than one mcpServers file (last: %q)", serverName, path))
			}
			merged[serverName] = entry
		}
	}
	if len(merged) == 0 {
		return nil, nil
	}
	return marshalMCPServers(merged, "the plugin manifest's mcpServers files")
}

// manifestMCPServerPaths returns the file paths the manifest's mcpServers
// declares: one for a string, each element for an array of strings. It
// returns nil paths and no error when the value is absent, null, or an
// object (inline servers, handled by the caller), and an error for any other
// shape or an empty path.
func manifestMCPServerPaths(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '{' {
		return nil, nil
	}
	invalid := errors.New("plugin manifest mcpServers must be an object, a path, or an array of paths")
	var paths []string
	switch trimmed[0] {
	case '"':
		var path string
		if err := json.Unmarshal(trimmed, &path); err != nil {
			return nil, invalidMCPServers(fmt.Errorf("%w: %w", invalid, err))
		}
		paths = []string{path}
	case '[':
		if err := json.Unmarshal(trimmed, &paths); err != nil {
			return nil, invalidMCPServers(fmt.Errorf("%w: %w", invalid, err))
		}
		if paths == nil {
			paths = []string{}
		}
	default:
		return nil, invalidMCPServers(invalid)
	}
	// Same bound the parser applies to the other component arrays, so a
	// crafted manifest cannot make Materialize and Health read thousands of files.
	if len(paths) > plugins.MaxComponentsPerGroup {
		return nil, invalidMCPServers(fmt.Errorf("plugin manifest mcpServers declares %d paths, exceeding the limit of %d",
			len(paths), plugins.MaxComponentsPerGroup))
	}
	if slices.Contains(paths, "") {
		return nil, invalidMCPServers(errors.New("plugin manifest mcpServers path must not be empty"))
	}
	return paths, nil
}

// mcpServersFromFile reads rel inside root and returns its "mcpServers"
// object. exists is false, with no error, when the file is missing; an
// existing file that declares no servers returns an empty map.
func mcpServersFromFile(root *os.Root, rel string) (servers map[string]json.RawMessage, exists bool, err error) {
	data, err := root.ReadFile(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", rel, err)
	}
	var doc struct {
		McpServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, true, invalidMCPServers(fmt.Errorf("parsing %s: %w", rel, err))
	}
	return doc.McpServers, true, nil
}

// marshalMCPServers encodes a server map read from source.
func marshalMCPServers(servers map[string]json.RawMessage, source string) (json.RawMessage, error) {
	data, err := json.Marshal(servers)
	if err != nil {
		return nil, fmt.Errorf("marshaling mcpServers from %s: %w", source, err)
	}
	return data, nil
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
