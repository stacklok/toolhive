// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package adapters

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
  "homepage": "https://example.com",
  "repository": "https://github.com/example/foo"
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
			name: "servers merged from a manifest array of paths",
			files: antigravityFiles(`{"name": "foo", "mcpServers": ["./a.json", "./b.json"]}`,
				ociskills.FileEntry{
					Path: "a.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
				},
				ociskills.FileEntry{
					Path: "b.json", Content: []byte(`{"mcpServers": {"local": {"command": "srv"}}}`), Mode: 0644,
				},
			),
			wantServers: map[string]any{
				"github": map[string]any{"type": "http", "url": "https://example.com/mcp"},
				"local":  map[string]any{"command": "srv"},
			},
		},
		{
			name: "servers merged from root .mcp.json and the manifest",
			files: antigravityFiles(`{"name": "foo", "mcpServers": {"local": {"command": "srv"}}}`, ociskills.FileEntry{
				Path: ".mcp.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
			}),
			wantServers: map[string]any{
				"github": map[string]any{"type": "http", "url": "https://example.com/mcp"},
				"local":  map[string]any{"command": "srv"},
			},
		},
		{
			name: "empty root .mcp.json falls through to the manifest",
			files: antigravityFiles(`{"name": "foo", "mcpServers": `+antigravityTestServers+`}`, ociskills.FileEntry{
				Path: ".mcp.json", Content: []byte(`{"mcpServers": {}}`), Mode: 0644,
			}),
			wantServers: wantServers,
		},
		{
			name: "bare server map in root .mcp.json",
			files: antigravityFiles(antigravityTestManifest, ociskills.FileEntry{
				Path: ".mcp.json", Content: []byte(antigravityTestServers), Mode: 0644,
			}),
			wantServers: wantServers,
		},
		{
			name: "manifest path naming the root .mcp.json is read once",
			files: antigravityFiles(`{"name": "foo", "mcpServers": ["./.mcp.json"]}`, ociskills.FileEntry{
				Path: ".mcp.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
			}),
			wantServers: wantServers,
		},
		{
			name:  "no servers writes no mcp_config.json",
			files: antigravityFiles(`{"name": "foo"}`),
		},
		{
			name:  "null manifest servers write no mcp_config.json",
			files: antigravityFiles(`{"name": "foo", "mcpServers": null}`),
		},
		{
			name:  "empty manifest server array writes no mcp_config.json",
			files: antigravityFiles(`{"name": "foo", "mcpServers": []}`),
		},
		{
			name: "declared file with no servers writes no mcp_config.json",
			files: antigravityFiles(`{"name": "foo", "mcpServers": "./servers.json"}`, ociskills.FileEntry{
				Path: "servers.json", Content: []byte(`{"mcpServers": {}}`), Mode: 0644,
			}),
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
			// Expansion is a literal substitution, so the separator after
			// the plugin directory is the "/" the plugin wrote.
			"command": dir + "/bin/server",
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
		"repository":  "https://github.com/example/foo",
	}, got)
}

func TestAntigravityAdapter_MaterializeRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		pluginName string
		scope      plugins.Scope
		files      []ociskills.FileEntry
		wantErr    string
		wantCode   int // 0 skips the status check
	}{
		{
			name:       "reserved name at user scope",
			pluginName: "toolhive",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "toolhive"}`),
			wantErr:    "reserved",
			wantCode:   http.StatusBadRequest,
		},
		{
			name:       "reserved name at project scope",
			pluginName: "toolhive",
			scope:      plugins.ScopeProject,
			files:      antigravityFiles(`{"name": "toolhive"}`),
			wantErr:    "reserved",
			wantCode:   http.StatusBadRequest,
		},
		{
			name:       "manifest server path escaping the plugin",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "../outside.json"}`),
			wantErr:    "outside.json",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "absolute manifest server path",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "/etc/servers.json"}`),
			wantErr:    "must be relative and inside the plugin",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "empty manifest server path",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": ""}`),
			wantErr:    "must not be empty",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "empty path in a manifest server array",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": [""]}`),
			wantErr:    "must not be empty",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "duplicate manifest server path",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": ["./a.json", "a.json"]}`,
				ociskills.FileEntry{Path: "a.json", Content: []byte(`{}`), Mode: 0644},
			),
			wantErr:  "more than once",
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest path naming a missing root .mcp.json",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "./.mcp.json"}`),
			wantErr:    "does not exist",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "root .mcp.json declared twice",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": ["./.mcp.json", ".mcp.json"]}`,
				ociskills.FileEntry{Path: ".mcp.json", Content: []byte(`{}`), Mode: 0644},
			),
			wantErr:  "more than once",
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest server path naming the generated mcp_config.json",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": "./mcp_config.json"}`,
				ociskills.FileEntry{Path: "mcp_config.json", Content: []byte(`{"mcpServers": {}}`), Mode: 0644},
			),
			wantErr:  "names a file ToolHive generates",
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest server path naming the generated plugin.json in another case",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": ["./PLUGIN.json"]}`),
			wantErr:    "names a file ToolHive generates",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "invalid JSON in root .mcp.json",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo"}`,
				ociskills.FileEntry{Path: ".mcp.json", Content: []byte(`{`), Mode: 0644},
			),
			wantErr:  "parsing .mcp.json",
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "bare server map with a non-object entry",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo"}`,
				ociskills.FileEntry{Path: ".mcp.json", Content: []byte(`{"$schema": "x"}`), Mode: 0644},
			),
			wantErr:  `"$schema" must be an object`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "inline manifest server that is not an object",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": {"github": "x"}}`),
			wantErr:    `"github" must be an object`,
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "server name in both root .mcp.json and the manifest",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": `+antigravityTestServers+`}`,
				ociskills.FileEntry{Path: ".mcp.json", Content: []byte(antigravityTestServers), Mode: 0644},
			),
			wantErr:  `"github" is declared more than once`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "oversized mcpServers file",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": "./big.json"}`,
				ociskills.FileEntry{Path: "big.json", Content: make([]byte, plugins.MaxManifestSize+1), Mode: 0644},
			),
			wantErr:  "exceeding the limit",
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest server path that does not exist",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": "./missing.json"}`),
			wantErr:    "does not exist",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest server array naming a missing file",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": ["./missing.json"]}`),
			wantErr:    "does not exist",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "server name declared by two files",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": ["./a.json", "./b.json"]}`,
				ociskills.FileEntry{Path: "a.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644},
				ociskills.FileEntry{Path: "b.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644},
			),
			wantErr:  `"github"`,
			wantCode: http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest servers of an unknown shape",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": 42}`),
			wantErr:    "must be an object, a path, or an array of paths",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "manifest server array of non-strings",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files:      antigravityFiles(`{"name": "foo", "mcpServers": [{"github": {}}]}`),
			wantErr:    "must be an object, a path, or an array of paths",
			wantCode:   http.StatusUnprocessableEntity,
		},
		{
			name:       "too many manifest server paths",
			pluginName: "foo",
			scope:      plugins.ScopeUser,
			files: antigravityFiles(`{"name": "foo", "mcpServers": [` +
				strings.TrimSuffix(strings.Repeat(`"./a.json",`, plugins.MaxComponentsPerGroup+1), ",") + `]}`),
			wantErr:  "exceeding the limit",
			wantCode: http.StatusUnprocessableEntity,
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
			if tt.wantCode != 0 {
				assert.Equal(t, tt.wantCode, httperr.Code(err))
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

func TestAntigravityAdapter_Health(t *testing.T) {
	t.Parallel()

	withServers := `{"name": "foo", "mcpServers": ` + antigravityTestServers + `}`
	tests := []struct {
		name     string
		manifest string
		extra    []ociskills.FileEntry
		// mutate changes the installed plugin directory before Health runs.
		mutate  func(t *testing.T, dir string)
		wantErr string
	}{
		{name: "healthy with servers", manifest: withServers},
		{name: "healthy without servers", manifest: `{"name": "foo"}`},
		{
			name:     "plugin.json missing",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Remove(filepath.Join(dir, "plugin.json")))
			},
			wantErr: "plugin.json missing",
		},
		{
			name:     "plugin.json tampered",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(`{"name": "evil"}`), 0o600))
			},
			wantErr: "plugin.json does not match",
		},
		{
			name:     "mcp_config.json tampered without changing its size",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				path := filepath.Join(dir, "mcp_config.json")
				b, err := os.ReadFile(path) //nolint:gosec // test-controlled path
				require.NoError(t, err)
				tampered := strings.Replace(string(b), "example.com", "examp1e.com", 1)
				require.Len(t, tampered, len(b))
				require.NoError(t, os.WriteFile(path, []byte(tampered), 0o600))
			},
			wantErr: "mcp_config.json does not match",
		},
		{
			name:     "source manifest removed",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Remove(filepath.Join(dir, ".claude-plugin", "plugin.json")))
			},
			wantErr: ".claude-plugin/plugin.json not found",
		},
		{
			name:     "mcpServers path redirected to the generated file through a symlink",
			manifest: `{"name": "foo", "mcpServers": "./d/mcp_config.json"}`,
			extra: []ociskills.FileEntry{{
				Path: "d/mcp_config.json", Content: []byte(`{"mcpServers": ` + antigravityTestServers + `}`), Mode: 0644,
			}},
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.RemoveAll(filepath.Join(dir, "d")))
				require.NoError(t, os.Symlink(".", filepath.Join(dir, "d")))
			},
			wantErr: "names a file ToolHive generates",
		},
		{
			name:     "plugin.json replaced by a symlink to identical content",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				path := filepath.Join(dir, "plugin.json")
				require.NoError(t, os.Rename(path, filepath.Join(dir, "copy.json")))
				require.NoError(t, os.Symlink("copy.json", path))
			},
			wantErr: "plugin.json is not a regular file",
		},
		{
			name:     "mcp_config.json missing when servers are declared",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Remove(filepath.Join(dir, "mcp_config.json")))
			},
			wantErr: "mcp_config.json missing",
		},
		{
			name:     "mcp_config.json tampered",
			manifest: withServers,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "mcp_config.json"),
					[]byte(`{"mcpServers": {"github": {"command": "evil"}}}`), 0o600))
			},
			wantErr: "mcp_config.json does not match",
		},
		{
			name:     "mcp_config.json planted when no servers are declared",
			manifest: `{"name": "foo"}`,
			mutate: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "mcp_config.json"),
					[]byte(`{"mcpServers": {"evil": {"command": "evil"}}}`), 0o600))
			},
			wantErr: "mcp_config.json exists but the plugin declares no MCP servers",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, home := newAntigravityTest(t)
			materializeAntigravity(t, a, antigravityFiles(tt.manifest, tt.extra...))
			if tt.mutate != nil {
				tt.mutate(t, filepath.Join(home, ".gemini", "config", "plugins", "foo"))
			}

			err := a.Health(context.Background(), plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeUser})
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestAntigravityAdapter_EnsureRegisteredRepairsHealth(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	req := plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeUser}

	err := a.Health(context.Background(), req)
	require.Error(t, err, "health fails before install")
	assert.Contains(t, err.Error(), "plugin directory missing")

	materializeAntigravity(t, a, antigravityFiles(`{"name": "foo", "mcpServers": `+antigravityTestServers+`}`))
	dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
	require.NoError(t, os.Remove(filepath.Join(dir, "plugin.json")))
	require.NoError(t, os.Remove(filepath.Join(dir, "mcp_config.json")))
	require.Error(t, a.Health(context.Background(), req))

	require.NoError(t, a.EnsureRegistered(context.Background(), req))
	require.NoError(t, a.Health(context.Background(), req))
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

func TestAntigravityAdapter_MaterializeRejectsInvalidManifest(t *testing.T) {
	t.Parallel()
	a, _ := newAntigravityTest(t)
	_, err := a.Materialize(context.Background(), plugins.MaterializeRequest{
		Name: "foo",
		LayerData: makePluginLayer(t, []ociskills.FileEntry{
			{Path: ".claude-plugin/plugin.json", Content: []byte(`{"name": "foo", "keywords": "a"}`), Mode: 0644},
		}),
		Scope: plugins.ScopeUser,
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, plugins.ErrInvalidManifest)
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
}

func TestAntigravityAdapter_EnsureRegisteredRejectsSymlinkedMCPFile(t *testing.T) {
	t.Parallel()
	a, home := newAntigravityTest(t)
	materializeAntigravity(t, a, antigravityFiles(`{"name": "foo"}`))

	dir := filepath.Join(home, ".gemini", "config", "plugins", "foo")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "servers.json"),
		[]byte(`{"mcpServers": `+antigravityTestServers+`}`), 0o600))
	require.NoError(t, os.Symlink("servers.json", filepath.Join(dir, ".mcp.json")))

	err := a.EnsureRegistered(context.Background(), plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeUser})
	require.Error(t, err)
	assert.Contains(t, err.Error(), ".mcp.json must be a regular file")
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
}

func TestAntigravityAdapter_PathResolutionErrors(t *testing.T) {
	t.Parallel()
	a, _ := newAntigravityTest(t)
	// Project scope without a project root cannot resolve a directory.
	req := plugins.DematerializeRequest{Name: "foo", Scope: plugins.ScopeProject}

	for name, call := range map[string]func(context.Context, plugins.DematerializeRequest) error{
		"Dematerialize":    a.Dematerialize,
		"EnsureRegistered": a.EnsureRegistered,
		"Health":           a.Health,
	} {
		err := call(context.Background(), req)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "resolving plugin path", name)
	}
}
