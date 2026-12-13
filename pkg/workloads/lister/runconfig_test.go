// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package lister_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/runner"
	tt "github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads/lister"
)

func fullRunConfigJSON(t *testing.T, mode string) string {
	t.Helper()
	full := &runner.RunConfig{
		Name:            "full",
		RemoteURL:       "https://example.com/mcp",
		Transport:       tt.TransportTypeStdio,
		ProxyMode:       tt.ProxyModeSSE,
		Port:            8080,
		Group:           "team",
		ContainerLabels: map[string]string{"env": "prod"},
		IsolateNetwork:  true,
		PermissionProfile: &permissions.Profile{
			Network: &permissions.NetworkPermissions{Mode: mode},
		},
	}
	var buf bytes.Buffer
	require.NoError(t, full.WriteJSON(&buf))
	return buf.String()
}

func fromRunner(c *runner.RunConfig) lister.RunConfig {
	return lister.RunConfig{
		RemoteURL:       c.RemoteURL,
		Transport:       c.Transport,
		ProxyMode:       c.ProxyMode,
		Port:            c.Port,
		Group:           c.Group,
		ContainerLabels: c.ContainerLabels,
	}
}

func TestReadRunConfigMatchesRunner(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"all fields":                   fullRunConfigJSON(t, "bridge"),
		"empty":                        `{}`,
		"null labels":                  `{"container_labels":null,"remote_url":"http://h/mcp"}`,
		"stdio without proxy mode":     `{"transport":"stdio","port":1}`,
		"sse overrides proxy mode":     `{"transport":"sse","proxy_mode":"streamable-http"}`,
		"streamable without transport": `{"proxy_mode":"sse","remote_url":"http://h"}`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want, err := runner.ReadJSON(strings.NewReader(raw))
			require.NoError(t, err)
			got, err := lister.ReadRunConfig(strings.NewReader(raw))
			require.NoError(t, err)
			assert.Equal(t, fromRunner(want), got)
		})
	}

	got, err := lister.ReadRunConfig(strings.NewReader(tests["all fields"]))
	require.NoError(t, err)
	assert.Equal(t, lister.RunConfig{
		RemoteURL:       "https://example.com/mcp",
		Transport:       tt.TransportTypeStdio,
		ProxyMode:       tt.ProxyModeSSE,
		Port:            8080,
		Group:           "team",
		ContainerLabels: map[string]string{"env": "prod"},
	}, got)
}

func TestReadRunConfigRejectsWhatRunnerRejects(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{``, `{`, `{"port":"x"}`, `{"container_labels":[]}`} {
		_, runnerErr := runner.ReadJSON(strings.NewReader(raw))
		_, err := lister.ReadRunConfig(strings.NewReader(raw))
		assert.Equal(t, runnerErr != nil, err != nil, raw)
	}
}

//nolint:paralleltest // replaces the default slog logger
func TestReadRunConfigLogsLikeRunner(t *testing.T) {
	for _, mode := range []string{"bridge", "", "none", "host", "custom-net"} {
		raw := fullRunConfigJSON(t, mode)
		want := captureLogs(t, func() {
			_, err := runner.ReadJSON(strings.NewReader(raw))
			require.NoError(t, err)
		})
		got := captureLogs(t, func() {
			_, err := lister.ReadRunConfig(strings.NewReader(raw))
			require.NoError(t, err)
		})
		assert.Equal(t, want, got, mode)
	}
}
