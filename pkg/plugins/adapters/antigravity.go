// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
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

	manifest, mcpConfig, err := buildAntigravityFiles(root, pluginDir, req.Name)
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
	root, err := os.OpenRoot(pluginDir)
	if err != nil {
		return fmt.Errorf("opening plugin directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	manifest, mcpConfig, err := buildAntigravityFiles(root, pluginDir, name)
	if err != nil {
		return err
	}
	if err := writeAntigravityFile(pluginDir, antigravityManifestFile, manifest); err != nil {
		return err
	}
	if mcpConfig == nil {
		return removeStaleMCPConfig(root)
	}
	return writeAntigravityFile(pluginDir, antigravityMCPConfigFile, mcpConfig)
}

// buildAntigravityFiles derives the contents of the root plugin.json and
// mcp_config.json from the extracted tree in root, which is opened on
// pluginDir. mcpConfig is nil when the plugin declares no MCP servers. It
// reads but never writes, so Health can compare the on-disk files against it.
func buildAntigravityFiles(root *os.Root, pluginDir, name string) (manifest, mcpConfig []byte, err error) {
	parsed, err := readClaudeManifest(root)
	if err != nil {
		return nil, nil, err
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

	servers, err := antigravityMCPServers(root, parsed.McpServers)
	if err != nil {
		return nil, nil, err
	}
	if servers == nil {
		return manifest, nil, nil
	}
	mcpConfig, err = json.MarshalIndent(
		map[string]json.RawMessage{"mcpServers": expandPluginRoot(servers, pluginDir)}, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling %s: %w", antigravityMCPConfigFile, err)
	}
	return manifest, mcpConfig, nil
}

// readClaudeManifest reads and parses .claude-plugin/plugin.json through root,
// so neither the file nor its parent directory can be a symlink out of the
// plugin directory. A missing or invalid manifest is a 422.
func readClaudeManifest(root *os.Root) (*plugins.PluginManifest, error) {
	data, err := readBoundedFile(root, filepath.FromSlash(plugins.ManifestPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, unprocessable(fmt.Errorf("%s not found in plugin directory: %w",
			plugins.ManifestPath, plugins.ErrInvalidManifest))
	}
	if err != nil {
		return nil, err
	}
	parsed, err := plugins.ParsePluginManifestFromBytes(data)
	if err != nil {
		return nil, unprocessable(fmt.Errorf("reading plugin manifest: %w", err))
	}
	return parsed, nil
}

// readBoundedFile reads rel inside root. It must be a regular file (not a
// symlink) of at most plugins.MaxManifestSize bytes; anything else is a 422.
// A missing file returns an error satisfying errors.Is(err, os.ErrNotExist).
func readBoundedFile(root *os.Root, rel string) ([]byte, error) {
	info, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("checking %s: %w", rel, err)
	}
	if !info.Mode().IsRegular() {
		return nil, unprocessable(fmt.Errorf("%s must be a regular file", rel))
	}
	if info.Size() > plugins.MaxManifestSize {
		return nil, unprocessable(fmt.Errorf("%s is %d bytes, exceeding the limit of %d",
			rel, info.Size(), plugins.MaxManifestSize))
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", rel, err)
	}
	defer func() { _ = f.Close() }()
	// Bound the read too, in case the file grew after the Lstat.
	data, err := io.ReadAll(io.LimitReader(f, plugins.MaxManifestSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", rel, err)
	}
	if len(data) > plugins.MaxManifestSize {
		return nil, unprocessable(fmt.Errorf("%s exceeds the limit of %d bytes", rel, plugins.MaxManifestSize))
	}
	return data, nil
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
// install. A missing file is not an error.
func removeStaleMCPConfig(root *os.Root) error {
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

// unprocessable marks a plugin content error as a validation failure (422),
// like other manifest validation errors.
func unprocessable(err error) error {
	return httperr.WithCode(err, http.StatusUnprocessableEntity)
}

// antigravityMCPServers returns the plugin's MCP server map, or nil when it
// declares none. As in Claude Code, servers come from the root .mcp.json and
// from the manifest's mcpServers, which is an inline object, a path, or an
// array of paths (relative to the plugin root) to files shaped like .mcp.json.
// All sources are merged; a server name declared twice is an error, as is any
// other mcpServers shape. Entries are copied verbatim: Antigravity reads the
// same entry shape and ignores fields it does not know, such as "type".
func antigravityMCPServers(root *os.Root, manifestServers json.RawMessage) (json.RawMessage, error) {
	merged := map[string]json.RawMessage{}

	// The root .mcp.json is optional, so a missing file adds nothing.
	servers, rootMCPExists, err := mcpServersFromFile(root, claudeMCPConfigFile)
	if err != nil {
		return nil, err
	}
	if err := mergeMCPServers(merged, servers, claudeMCPConfigFile); err != nil {
		return nil, err
	}

	paths, err := manifestMCPServerPaths(manifestServers)
	if err != nil {
		return nil, err
	}
	if paths == nil {
		// Not a path declaration: an inline object, or nothing.
		inline, err := inlineMCPServers(manifestServers)
		if err != nil {
			return nil, err
		}
		if err := mergeMCPServers(merged, inline, "the plugin manifest"); err != nil {
			return nil, err
		}
	}
	if err := mergeManifestMCPFiles(root, merged, paths, rootMCPExists); err != nil {
		return nil, err
	}

	if len(merged) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("marshaling mcpServers: %w", err)
	}
	return data, nil
}

// mergeManifestMCPFiles merges the servers of each manifest mcpServers file
// into merged. A declared file that does not exist is an error. A path that is
// the root .mcp.json (in any case, or through a symlinked directory) is
// skipped when that file exists, because it was already merged.
func mergeManifestMCPFiles(root *os.Root, merged map[string]json.RawMessage, paths []string, rootMCPExists bool) error {
	for _, rel := range paths {
		if err := checkNotGeneratedFile(root, rel); err != nil {
			return err
		}
		if rootMCPExists && resolvesTo(root, rel, claudeMCPConfigFile) {
			continue
		}
		fileServers, exists, err := mcpServersFromFile(root, filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		if !exists {
			return unprocessable(fmt.Errorf("mcpServers file %q declared in the plugin manifest does not exist", rel))
		}
		if err := mergeMCPServers(merged, fileServers, rel); err != nil {
			return err
		}
	}
	return nil
}

// mergeMCPServers adds servers read from source into merged, rejecting a
// server name already declared by another source.
func mergeMCPServers(merged, servers map[string]json.RawMessage, source string) error {
	for serverName, entry := range servers {
		if _, dup := merged[serverName]; dup {
			return unprocessable(fmt.Errorf("MCP server %q is declared more than once (again in %s)", serverName, source))
		}
		merged[serverName] = entry
	}
	return nil
}

// manifestMCPServerPaths returns the cleaned file paths the manifest's
// mcpServers declares: one for a string, each element for an array of
// strings. It returns nil paths and no error when the value is absent, null,
// or an object (inline servers, handled by the caller). Any other shape, an
// empty, absolute, or escaping path, a duplicate path, or a path naming one
// of the generated root files is an error.
func manifestMCPServerPaths(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '{' {
		return nil, nil
	}
	invalid := errors.New("plugin manifest mcpServers must be an object, a path, or an array of paths")
	var declared []string
	switch trimmed[0] {
	case '"':
		var p string
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, unprocessable(fmt.Errorf("%w: %w", invalid, err))
		}
		declared = []string{p}
	case '[':
		if err := json.Unmarshal(trimmed, &declared); err != nil {
			return nil, unprocessable(fmt.Errorf("%w: %w", invalid, err))
		}
	default:
		return nil, unprocessable(invalid)
	}
	// Same bound the parser applies to the other component arrays, so a
	// crafted manifest cannot make Materialize and Health read thousands of files.
	if len(declared) > plugins.MaxComponentsPerGroup {
		return nil, unprocessable(fmt.Errorf("plugin manifest mcpServers declares %d paths, exceeding the limit of %d",
			len(declared), plugins.MaxComponentsPerGroup))
	}

	paths := make([]string, 0, len(declared))
	for _, p := range declared {
		clean, err := cleanMCPServerPath(p)
		if err != nil {
			return nil, err
		}
		if slices.Contains(paths, clean) {
			return nil, unprocessable(fmt.Errorf("plugin manifest mcpServers declares %q more than once", p))
		}
		paths = append(paths, clean)
	}
	return paths, nil
}

// cleanMCPServerPath validates a manifest mcpServers path and returns it
// cleaned. The path must be relative and stay inside the plugin directory,
// and must not name a root file ToolHive generates: reading the generated
// mcp_config.json back as an input would make Health's content check
// circular, and an empty one would be deleted after it was read.
func cleanMCPServerPath(p string) (string, error) {
	if p == "" {
		return "", unprocessable(errors.New("plugin manifest mcpServers path must not be empty"))
	}
	clean := path.Clean(p)
	if path.IsAbs(p) || filepath.IsAbs(p) || !filepath.IsLocal(filepath.FromSlash(clean)) {
		return "", unprocessable(fmt.Errorf("plugin manifest mcpServers path %q must be relative and inside the plugin", p))
	}
	for _, generated := range []string{antigravityManifestFile, antigravityMCPConfigFile} {
		// EqualFold: on a case-insensitive filesystem a differently cased
		// name is the same file.
		if strings.EqualFold(clean, generated) {
			return "", unprocessable(fmt.Errorf("plugin manifest mcpServers path %q names a file ToolHive generates", p))
		}
	}
	return clean, nil
}

// checkNotGeneratedFile rejects a manifest mcpServers path that resolves, for
// example through a symlinked directory, to one of the generated root files.
// A missing path is left for the caller to report.
func checkNotGeneratedFile(root *os.Root, rel string) error {
	if resolvesTo(root, rel, antigravityManifestFile, antigravityMCPConfigFile) {
		return unprocessable(fmt.Errorf("plugin manifest mcpServers path %q names a file ToolHive generates", rel))
	}
	return nil
}

// resolvesTo reports whether the slash path rel inside root is the same file
// as one of the root-level targets. It compares files, not names, so case
// folding and symlinked directories are handled. A missing file matches
// nothing.
func resolvesTo(root *os.Root, rel string, targets ...string) bool {
	info, err := root.Stat(filepath.FromSlash(rel))
	if err != nil {
		return false
	}
	for _, target := range targets {
		if t, err := root.Lstat(target); err == nil && os.SameFile(info, t) {
			return true
		}
	}
	return false
}

// mcpServersFromFile reads rel inside root and returns its servers. exists is
// false, with no error, when the file is missing; an existing file that
// declares no servers returns an empty map.
func mcpServersFromFile(root *os.Root, rel string) (servers map[string]json.RawMessage, exists bool, err error) {
	data, err := readBoundedFile(root, rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	servers, err = parseMCPServersFile(data)
	if err != nil {
		return nil, true, unprocessable(fmt.Errorf("parsing %s: %w", rel, err))
	}
	return servers, true, nil
}

// parseMCPServersFile parses a file shaped like .mcp.json. Claude Code accepts
// both the wrapped {"mcpServers": {...}} form and a bare server map, so the
// file is treated as a bare map when it has no "mcpServers" key.
func parseMCPServersFile(data []byte) (map[string]json.RawMessage, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	wrapped, ok := doc["mcpServers"]
	if !ok {
		return doc, validateMCPServerEntries(doc)
	}
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(wrapped, &servers); err != nil {
		return nil, fmt.Errorf("mcpServers must be an object: %w", err)
	}
	return servers, validateMCPServerEntries(servers)
}

// inlineMCPServers parses the manifest's inline mcpServers object. Absent or
// null declares no servers.
func inlineMCPServers(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &servers); err != nil {
		return nil, unprocessable(fmt.Errorf("parsing the plugin manifest mcpServers: %w", err))
	}
	if err := validateMCPServerEntries(servers); err != nil {
		return nil, unprocessable(fmt.Errorf("the plugin manifest mcpServers: %w", err))
	}
	return servers, nil
}

// validateMCPServerEntries requires every server entry to be a JSON object,
// so a stray top-level key in a bare server map is not taken for a server.
func validateMCPServerEntries(servers map[string]json.RawMessage) error {
	for serverName, entry := range servers {
		if t := bytes.TrimSpace(entry); len(t) == 0 || t[0] != '{' {
			return fmt.Errorf("MCP server %q must be an object", serverName)
		}
	}
	return nil
}

// expandPluginRoot replaces ${CLAUDE_PLUGIN_ROOT} in the MCP server entries
// with pluginDir, so stdio servers that run a script bundled with the plugin
// still find it: Antigravity does not expand the variable. The path is
// JSON-escaped before substitution, so the result stays valid JSON.
func expandPluginRoot(servers json.RawMessage, pluginDir string) json.RawMessage {
	if !strings.Contains(string(servers), claudePluginRootVar) {
		return servers
	}
	// Marshaling a string never fails; invalid UTF-8 is replaced, not rejected.
	quoted, _ := json.Marshal(pluginDir)
	escaped := string(quoted[1 : len(quoted)-1])
	return json.RawMessage(strings.ReplaceAll(string(servers), claudePluginRootVar, escaped))
}
