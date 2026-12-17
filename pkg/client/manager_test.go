// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/config"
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

// TestRegisterClientsSkipsIncompatibleServerNames verifies that registering
// T3 Code skips workloads whose names violate T3 Code's McpServerName schema
// while still writing all compatible workloads, and avoids creating an empty
// settings.json when every workload is incompatible.
//
// Not parallel: mutates T3CODE_HOME.
func TestRegisterClientsSkipsIncompatibleServerNames(t *testing.T) {
	t.Run("mixed valid and incompatible workloads", func(t *testing.T) {
		t3Home := t.TempDir()
		t.Setenv("T3CODE_HOME", t3Home)

		m := &defaultManager{}
		workloads := []core.Workload{
			{Name: "io.github.foo", URL: "http://127.0.0.1:8080/mcp", TransportType: types.TransportTypeStreamableHTTP},
			{Name: "fetch", URL: "http://127.0.0.1:8081/mcp", TransportType: types.TransportTypeStreamableHTTP},
			{Name: "t3-code", URL: "http://127.0.0.1:8082/mcp", TransportType: types.TransportTypeStreamableHTTP},
			{Name: "1password", URL: "http://127.0.0.1:8083/mcp", TransportType: types.TransportTypeStreamableHTTP},
			{Name: "github", URL: "http://127.0.0.1:8084/mcp", TransportType: types.TransportTypeStreamableHTTP},
		}

		err := m.RegisterClients([]Client{{Name: T3Code}}, workloads)
		require.NoError(t, err)

		raw, err := os.ReadFile(filepath.Join(t3Home, "userdata", "settings.json"))
		require.NoError(t, err)

		var parsed map[string]any
		require.NoError(t, json.Unmarshal(raw, &parsed))
		servers, ok := parsed["mcpServers"].(map[string]any)
		require.True(t, ok)

		assert.Contains(t, servers, "fetch")
		assert.Contains(t, servers, "github")
		assert.NotContains(t, servers, "io.github.foo")
		assert.NotContains(t, servers, "t3-code")
		assert.NotContains(t, servers, "1password")
	})

	t.Run("only incompatible workloads does not create empty settings file", func(t *testing.T) {
		t3Home := t.TempDir()
		t.Setenv("T3CODE_HOME", t3Home)

		m := &defaultManager{}
		workloads := []core.Workload{
			{Name: "io.github.foo", URL: "http://127.0.0.1:8080/mcp", TransportType: types.TransportTypeStreamableHTTP},
			{Name: "t3-code", URL: "http://127.0.0.1:8081/mcp", TransportType: types.TransportTypeStreamableHTTP},
		}

		err := m.RegisterClients([]Client{{Name: T3Code}}, workloads)
		require.NoError(t, err)
		require.NoFileExists(t, filepath.Join(t3Home, "userdata", "settings.json"))
	})
}

// TestAddServerToClientsSkipsIncompatibleServerName verifies that single-server
// registration (e.g. "thv run") skips T3 Code without creating settings.json
// when the server name is incompatible, and writes compatible names normally.
//
// Not parallel: mutates T3CODE_HOME.
func TestAddServerToClientsSkipsIncompatibleServerName(t *testing.T) {
	t3Home := t.TempDir()
	t.Setenv("T3CODE_HOME", t3Home)

	cfgProvider, cleanup := CreateTestConfigProvider(t, &config.Config{
		Clients: config.Clients{
			RegisteredClients: []string{string(T3Code)},
		},
	})
	t.Cleanup(cleanup)

	m := &defaultManager{configProvider: cfgProvider}
	settingsPath := filepath.Join(t3Home, "userdata", "settings.json")

	err := m.AddServerToClients(
		context.Background(), "io.github.foo", "http://127.0.0.1:8080/mcp",
		types.TransportTypeStreamableHTTP.String(), "",
	)
	require.NoError(t, err)
	require.NoFileExists(t, settingsPath)

	err = m.AddServerToClients(
		context.Background(), "fetch", "http://127.0.0.1:8081/mcp",
		types.TransportTypeStreamableHTTP.String(), "",
	)
	require.NoError(t, err)

	raw, err := os.ReadFile(settingsPath)
	require.NoError(t, err)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal(raw, &parsed))
	servers, ok := parsed["mcpServers"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, servers, "fetch")
	assert.NotContains(t, servers, "io.github.foo")
}
