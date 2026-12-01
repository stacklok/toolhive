// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/plugins"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

const (
	antigravityTestManifest = `{
  "name": "foo",
  "version": "1.2.3",
  "description": "A test plugin",
  "author": {"name": "Jane Doe", "email": "jane@example.com"},
  "license": "Apache-2.0",
  "keywords": ["a", "b"],
  "homepage": "https://example.com"
}`
	antigravityTestServers = `{"github": {"type": "http", "url": "https://example.com/mcp"}}`
)

// antigravityFiles returns a plugin tree whose manifest is manifest, plus a
// skill and the extra entries.
func antigravityFiles(manifest string, extra ...ociskills.FileEntry) []ociskills.FileEntry {
	return append([]ociskills.FileEntry{
		{Path: ".claude-plugin/plugin.json", Content: []byte(manifest), Mode: 0644},
		{Path: "skills/useful/SKILL.md", Content: []byte("# useful"), Mode: 0644},
	}, extra...)
}

// newAntigravityTest returns an adapter rooted at a temp home plus that home.
func newAntigravityTest(t *testing.T) (*AntigravityAdapter, string) {
	t.Helper()
	home := resolvedTempDir(t)
	return NewAntigravityAdapter(newTestClientManager(t, home)), home
}

// materializeAntigravity installs files as a user-scope plugin named foo.
func materializeAntigravity(t *testing.T, a *AntigravityAdapter, files []ociskills.FileEntry) *plugins.MaterializeResult {
	t.Helper()
	res, err := a.Materialize(context.Background(), plugins.MaterializeRequest{
		Name:       "foo",
		LayerData:  makePluginLayer(t, files),
		Scope:      plugins.ScopeUser,
		Components: plugins.ComponentInventory{"skills": 1},
	})
	require.NoError(t, err)
	return res
}

// readJSONFile parses the JSON file at path into a generic map.
func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test-controlled path
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

func TestAntigravityAdapter_MaterializeWritesRootFiles(t *testing.T) {
	t.Parallel()

	wantServers := map[string]any{
		"github": map[string]any{"type": "http", "url": "https://example.com/mcp"},
	}
	tests := []struct {
		name        string
		files       []ociskills.FileEntry
		wantServers map[string]any
	}{
		{
			name: "servers from root .mcp.json",
			files: antigravityFiles(antigravityTestManifest, ociskills.FileEntry{
				Path: ".mcp.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
			}),
			wantServers: wantServers,
		},
		{
			name:        "servers inline in the manifest",
			files:       antigravityFiles(`{"name": "foo", "mcpServers": ` + antigravityTestServers + `}`),
			wantServers: wantServers,
		},
		{
			name: "servers from a manifest path",
			files: antigravityFiles(`{"name": "foo", "mcpServers": "./config/servers.json"}`, ociskills.FileEntry{
				Path: "config/servers.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
			}),
			wantServers: wantServers,
		},
		{
			name:  "no servers writes no mcp_config.json",
			files: antigravityFiles(`{"name": "foo"}`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, home := newAntigravityTest(t)
			res := materializeAntigravity(t, a, tt.files)

			dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
			assert.Equal(t, dir, res.InstallPath)
			assert.FileExists(t, filepath.Join(dir, "skills", "useful", "SKILL.md"))
			assert.Equal(t, "foo", readJSONFile(t, filepath.Join(dir, "plugin.json"))["name"])

			mcpPath := filepath.Join(dir, "mcp_config.json")
			if tt.wantServers == nil {
				assert.NoFileExists(t, mcpPath)
				return
			}
			assert.Equal(t, map[string]any{"mcpServers": tt.wantServers}, readJSONFile(t, mcpPath))
		})
	}
}

func TestAntigravityAdapter_ExpandsPluginRoot(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	materializeAntigravity(t, a, antigravityFiles(antigravityTestManifest, ociskills.FileEntry{
		Path:    ".mcp.json",
		Content: []byte(`{"mcpServers": {"local": {"command": "${CLAUDE_PLUGIN_ROOT}/bin/server", "args": ["--root", "${CLAUDE_PLUGIN_ROOT}"]}}}`),
		Mode:    0644,
	}))

	dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
	assert.Equal(t, map[string]any{"mcpServers": map[string]any{
		"local": map[string]any{
			"command": filepath.Join(dir, "bin") + string(filepath.Separator) + "server",
			"args":    []any{"--root", dir},
		},
	}}, readJSONFile(t, filepath.Join(dir, "mcp_config.json")))
}

func TestAntigravityAdapter_ManifestFieldsMapped(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	materializeAntigravity(t, a, antigravityFiles(antigravityTestManifest))

	got := readJSONFile(t, filepath.Join(home, ".gemini", "config", "plugins", "foo", "plugin.json"))
	assert.Equal(t, map[string]any{
		"name":        "foo",
		"version":     "1.2.3",
		"description": "A test plugin",
		"author":      "Jane Doe",
		"license":     "Apache-2.0",
		"keywords":    []any{"a", "b"},
		"homepage":    "https://example.com",
	}, got)
}

func TestAntigravityAdapter_MaterializeRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		pluginName  string
		scope       plugins.Scope
		files       []ociskills.FileEntry
		wantErr     string
		wantBadName bool
	}{
		{
			name:        "reserved name at user scope",
			pluginName:  "toolhive",
			scope:       plugins.ScopeUser,
			files:       antigravityFiles(`{"name": "toolhive"}`),
			wantErr:     "reserved",
			wantBadName: true,
		},
		{
			name:        "reserved name at project scope",
			pluginName:  "toolhive",
			scope:       plugins.ScopeProject,
			files:       antigravityFiles(`{"name": "toolhive"}`),
			wantErr:     "reserved",
			wantBadName: true,
		},
		{
			name:       "manifest server path escaping the plugin",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "../outside.json"}`),
			wantErr:    "outside.json",
		},
		{
			name:       "manifest server path that does not exist",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "./missing.json"}`),
			wantErr:    "does not exist",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, _ := newAntigravityTest(t)
			_, err := a.Materialize(context.Background(), plugins.MaterializeRequest{
				Name:        tt.pluginName,
				LayerData:   makePluginLayer(t, tt.files),
				Scope:       tt.scope,
				ProjectRoot: resolvedTempDir(t),
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			if tt.wantBadName {
				assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
			}
		})
	}
}

func TestAntigravityAdapter_DroppedComponents(t *testing.T) {
	t.Parallel()
	a, _ := newAntigravityTest(t)

	res, err := a.Materialize(context.Background(), plugins.MaterializeRequest{
		Name:      "foo",
		LayerData: makePluginLayer(t, antigravityFiles(`{"name": "foo"}`)),
		Scope:     plugins.ScopeUser,
		Components: plugins.ComponentInventory{
			"commands": 1, "agents": 1, "skills": 1, "hooks": 1, "mcpServers": 1, "lspServers": 1,
		},
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []plugins.ComponentType{
		plugins.ComponentCommands, plugins.ComponentHooks, plugins.ComponentLSP,
	}, res.DroppedComponents)
	assert.ElementsMatch(t, a.SupportedComponents(), res.InstalledComponents)
	assert.False(t, res.ProjectScopeDegraded)
}

func TestAntigravityAdapter_ProjectScopeLifecycle(t *testing.T) {
	t.Parallel()
	a, _ := newAntigravityTest(t)
	projectRoot := resolvedTempDir(t)

	// A Codex marketplace directory shares the parent and must survive.
	codexDir := filepath.Join(projectRoot, ".agents", "plugins", "toolhive")
	require.NoError(t, os.MkdirAll(codexDir, 0o750))

	res, err := a.Materialize(context.Background(), plugins.MaterializeRequest{
		Name:        "foo",
		LayerData:   makePluginLayer(t, antigravityFiles(`{"name": "foo"}`)),
		Scope:       plugins.ScopeProject,
		ProjectRoot: projectRoot,
	})
	require.NoError(t, err)
	dir := filepath.Join(projectRoot, ".agents", "plugins", "foo")
	assert.Equal(t, dir, res.InstallPath)

	req := plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeProject, ProjectRoot: projectRoot}
	require.NoError(t, a.Health(context.Background(), req))
	require.NoError(t, a.Dematerialize(context.Background(), req))
	assert.NoDirExists(t, dir)
	require.NoError(t, a.Dematerialize(context.Background(), req), "dematerialize must be idempotent")

	reserved := plugins.DematerializeRequest{Name: "toolhive", Scope: plugins.ScopeProject, ProjectRoot: projectRoot}
	require.NoError(t, a.Dematerialize(context.Background(), reserved))
	assert.DirExists(t, codexDir, "the reserved name must never delete the Codex marketplace directory")
}

func TestAntigravityAdapter_HealthAndEnsureRegistered(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	req := plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeUser}

	require.Error(t, a.Health(context.Background(), req), "health fails before install")

	materializeAntigravity(t, a, antigravityFiles(`{"name": "foo", "mcpServers": `+antigravityTestServers+`}`))
	require.NoError(t, a.Health(context.Background(), req))

	dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
	require.NoError(t, os.Remove(filepath.Join(dir, "plugin.json")))
	require.NoError(t, os.Remove(filepath.Join(dir, "mcp_config.json")))
	err := a.Health(context.Background(), req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plugin.json")

	require.NoError(t, a.EnsureRegistered(context.Background(), req))
	require.NoError(t, a.Health(context.Background(), req))
	assert.FileExists(t, filepath.Join(dir, "mcp_config.json"))
}

func TestAntigravityAdapter_EnsureRegisteredRemovesStaleMCPConfig(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	materializeAntigravity(t, a, antigravityFiles(`{"name": "foo"}`))

	stale := filepath.Join(home, ".gemini", "config", "plugins", "foo", "mcp_config.json")
	require.NoError(t, os.WriteFile(stale, []byte(`{"mcpServers": {}}`), 0o600))

	require.NoError(t, a.EnsureRegistered(context.Background(), plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeUser}))
	assert.NoFileExists(t, stale)
}

// The generated root files must be the only difference between the on-disk
// tree and the layer, so sync can exclude them from the content digest.
func TestAntigravityAdapter_GeneratedFilesCoverDigestDifference(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	files := antigravityFiles(antigravityTestManifest, ociskills.FileEntry{
		Path: ".mcp.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
	})
	materializeAntigravity(t, a, files)

	layerFiles := make([]lockfile.ContentFile, 0, len(files))
	for _, f := range files {
		layerFiles = append(layerFiles, lockfile.ContentFile{Path: f.Path, Content: f.Content})
	}
	want, err := lockfile.ContentDigest(layerFiles)
	require.NoError(t, err)

	dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
	got, err := lockfile.ContentDigestFromDir(dir, a.GeneratedFiles()...)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestAntigravityAdapter_ScopeSupport(t *testing.T) {
	t.Parallel()
	ss := (&AntigravityAdapter{}).ScopeSupport()
	assert.False(t, ss.DegradesOnProjectScope)
	assert.Empty(t, ss.Reason)
}
