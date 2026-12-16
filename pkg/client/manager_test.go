// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TestUnregisterClientsMissingConfigFile covers a client registered before
// its config path moved (e.g. Antigravity from ~/.gemini/antigravity to
// ~/.gemini/config): with no file at the current path, unregistering must
// succeed instead of aborting "thv client remove".
//
// Not parallel: FindClientConfig resolves the home directory from $HOME.
func TestUnregisterClientsMissingConfigFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	m := &defaultManager{}
	workloads := []core.Workload{{Name: "fetch"}, {Name: "github"}}

	err := m.UnregisterClients(context.Background(), []Client{{Name: Antigravity}}, workloads)
	require.NoError(t, err)
}

// TestRegisterClientsSkipsUnsupportedSSE checks the generated client configs,
// including stdio backends exposed via both proxy modes.
//
//nolint:paralleltest // HOME, client overrides, and the default logger are process-global.
func TestRegisterClientsSkipsUnsupportedSSE(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(home, "pi"))

	const (
		directSSE   = "http://127.0.0.1:41000/sse"
		directHTTP  = "http://127.0.0.1:41001/mcp"
		proxiedSSE  = "http://127.0.0.1:41002/sse#stdio-sse"
		proxiedHTTP = "http://127.0.0.1:41003/mcp"
	)
	workloads := []core.Workload{
		{Name: "legacy", URL: directSSE, TransportType: types.TransportTypeSSE},
		{Name: "modern", URL: directHTTP, TransportType: types.TransportTypeStreamableHTTP},
		{Name: "stdio-sse", URL: proxiedSSE, TransportType: types.TransportTypeStdio, ProxyMode: types.ProxyModeSSE.String()},
		{Name: "stdio-http", URL: proxiedHTTP, TransportType: types.TransportTypeStdio},
	}
	for _, tc := range []struct {
		app         ClientApp
		urlField    string
		httpType    string
		supportsSSE bool
	}{
		{Pi, "url", "http", false},
		{Antigravity, "serverUrl", "", false},
		{Cursor, "url", "http", true},
	} {
		t.Run(string(tc.app), func(t *testing.T) {
			m := &defaultManager{}
			clients := []Client{{Name: tc.app}}
			if !tc.supportsSSE {
				require.NoError(t, m.RegisterClients(clients, workloads[:1]))
				_, err := FindClientConfig(tc.app)
				assert.ErrorIs(t, err, ErrConfigFileNotFound)
			}
			cf, err := FindClientConfig(tc.app)
			if errors.Is(err, ErrConfigFileNotFound) {
				cf, err = CreateClientConfig(tc.app)
			}
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(cf.Path, []byte(`{"userSetting":true,"mcpServers":{"custom":{"command":"custom-mcp"},"legacy":{"command":"existing-mcp"}}}`), 0600))

			var log bytes.Buffer
			oldLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn})))
			t.Cleanup(func() { slog.SetDefault(oldLogger) })
			require.NoError(t, m.RegisterClients(clients, workloads))

			data, err := os.ReadFile(cf.Path)
			require.NoError(t, err)
			var cfg struct {
				UserSetting bool
				MCPServers  map[string]map[string]string
			}
			require.NoError(t, json.Unmarshal(data, &cfg))
			assert.True(t, cfg.UserSetting)
			assert.Equal(t, "custom-mcp", cfg.MCPServers["custom"]["command"])
			assert.Equal(t, directHTTP, cfg.MCPServers["modern"][tc.urlField])
			assert.Equal(t, proxiedHTTP, cfg.MCPServers["stdio-http"][tc.urlField])
			assert.Equal(t, tc.httpType, cfg.MCPServers["modern"]["type"])
			assert.Equal(t, tc.httpType, cfg.MCPServers["stdio-http"]["type"])
			if tc.supportsSSE {
				assert.Equal(t, directSSE, cfg.MCPServers["legacy"][tc.urlField])
				assert.Equal(t, proxiedSSE, cfg.MCPServers["stdio-sse"][tc.urlField])
				assert.Empty(t, log.String())
			} else {
				assert.Equal(t, map[string]string{"command": "existing-mcp"}, cfg.MCPServers["legacy"])
				assert.NotContains(t, cfg.MCPServers, "stdio-sse")
				assert.Contains(t, log.String(), "server=legacy")
				assert.Contains(t, log.String(), "server=stdio-sse")
				assert.Contains(t, log.String(), "transport=sse")
				assert.Contains(t, log.String(), "Streamable HTTP")
			}
		})
	}
}
