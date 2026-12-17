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
// while still writing all compatible workloads.
//
// Not parallel: mutates T3CODE_HOME.
func TestRegisterClientsSkipsIncompatibleServerNames(t *testing.T) {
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
}
