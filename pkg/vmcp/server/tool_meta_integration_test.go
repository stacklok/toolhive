// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertToolMetaPassthrough checks the tools served by startRealMCPBackendWithMeta
// after a round trip through vMCP: only the custom key survives on
// list_items, and tools with vMCP-owned-only (reserved and securitySchemes) or
// no _meta render no _meta.
func assertToolMetaPassthrough(t *testing.T, tools []map[string]any) {
	t.Helper()

	byName := make(map[string]map[string]any, len(tools))
	for _, tool := range tools {
		name, ok := tool["name"].(string)
		require.True(t, ok)
		byName[name] = tool
	}
	require.Contains(t, byName, "list_items")
	require.Contains(t, byName, "vmcp_owned_only_meta")
	require.Contains(t, byName, "plain_tool")

	assert.Equal(t, map[string]any{"io.example/activityTitle": "Listing items"}, byName["list_items"]["_meta"])
	assert.NotContains(t, byName["vmcp_owned_only_meta"], "_meta")
	assert.NotContains(t, byName["plain_tool"], "_meta")
}

func TestIntegration_ToolMeta_LegacyAndModernToolsList(t *testing.T) {
	t.Parallel()

	ts := newRealTestServer(t, startRealMCPBackendWithMeta(t))

	t.Run("legacy", func(t *testing.T) {
		t.Parallel()
		client := NewMCPTestClient(t, ts.URL)
		client.InitializeSession()

		var envelope struct {
			Result struct {
				Tools []map[string]any `json:"tools"`
			} `json:"result"`
		}
		// Session tools register asynchronously after initialize.
		require.Eventually(t, func() bool {
			resp := client.ListTools()
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK {
				return false
			}
			envelope.Result.Tools = nil
			return json.Unmarshal(body, &envelope) == nil && len(envelope.Result.Tools) == 3
		}, 5*time.Second, 50*time.Millisecond, "tools/list should expose the backend's three tools")
		assertToolMetaPassthrough(t, envelope.Result.Tools)
	})

	t.Run("modern", func(t *testing.T) {
		t.Parallel()
		resp, decoded := postModern(t, ts.URL, "tools/list", nil, 3, "")
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		raw, err := json.Marshal(decoded["result"])
		require.NoError(t, err)
		var result struct {
			Tools []map[string]any `json:"tools"`
		}
		require.NoError(t, json.Unmarshal(raw, &result))
		assertToolMetaPassthrough(t, result.Tools)
	})
}
