// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/llmgateway"
)

func TestResolveLLMLaunch(t *testing.T) {
	t.Parallel()

	antigravity := llmgateway.LaunchSpec{
		Client: "antigravity",
		Binary: "agy",
		// ProxyOrigin strips the /v1 path: agy appends /v1beta itself.
		Env:  []string{"GEMINI_API_KEY=thv-proxy", "GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:43123"},
		Args: []string{"--settings", `{"modelProvider":"gemini"}`},
	}

	tests := []struct {
		name    string
		client  string
		want    llmgateway.LaunchSpec
		wantErr string
	}{
		{name: "client ID", client: "antigravity", want: antigravity},
		{name: "binary name", client: "agy", want: antigravity},
		{name: "unknown client", client: "nope", wantErr: `unknown client "nope"`},
		{name: "client without LLM support", client: "zed", wantErr: "does not support LLM gateway configuration"},
		{name: "file-configured client by ID", client: "gemini-cli", wantErr: `configure it with "thv llm setup"`},
		{name: "file-configured client by binary", client: "claude", wantErr: `client "claude-code" is not launched`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cm := NewTestClientManagerWithHome(t.TempDir())
			got, err := cm.ResolveLLMLaunch(tt.client, "http://127.0.0.1:43123/v1")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveLLMLaunch_InvalidEnvSpec(t *testing.T) {
	t.Parallel()
	cm := &ClientManager{homeDir: t.TempDir(), clientIntegrations: []clientAppConfig{{
		ClientType:     "tool",
		LLMGatewayMode: llmgateway.ModeLaunch,
		LLMBinaryName:  "tool",
		LLMLaunchEnv:   []LLMEnvFileKeySpec{{Name: "BASE", ValueField: "NoSuchField"}},
	}}}
	_, err := cm.ResolveLLMLaunch("tool", "http://127.0.0.1:1/v1")
	require.ErrorContains(t, err, `unknown ValueField "NoSuchField"`)
}

// TestLaunchModeWritesNoFiles pins that the file writers refuse a launch-mode
// client instead of patching a meaningless path, and the env-file writers
// have nothing to do for it.
func TestLaunchModeWritesNoFiles(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	cm := NewTestClientManagerWithHome(home)

	_, err := cm.ConfigureLLMGateway(Antigravity, llmgateway.ApplyConfig{ProxyBaseURL: "http://127.0.0.1:1/v1"})
	require.ErrorContains(t, err, `configured at launch time by "thv llm run"`)
	require.ErrorContains(t, cm.RevertLLMGateway(Antigravity, filepath.Join(home, "x"), false), "configured at launch time")

	envPath, err := cm.ConfigureEnvFile(Antigravity, llmgateway.ApplyConfig{})
	require.NoError(t, err)
	assert.Empty(t, envPath)

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Empty(t, entries, "launch mode must not write anything under the home directory")
}

func TestDetectedLLMGatewayClients_Antigravity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		stateDir bool
		binary   bool
		want     bool
	}{
		{name: "state dir and agy on PATH", stateDir: true, binary: true, want: true},
		{name: "agy missing from PATH", stateDir: true, binary: false, want: false},
		{name: "state dir missing", stateDir: false, binary: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			if tt.stateDir {
				require.NoError(t, os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0o700))
			}
			cm := NewTestClientManagerWithHome(home)
			cm.lookPath = func(name string) (string, error) {
				if tt.binary && name == "agy" {
					return "/usr/local/bin/agy", nil
				}
				return "", errors.New("not found")
			}
			assert.Equal(t, tt.want, slices.Contains(cm.DetectedLLMGatewayClients(), Antigravity))
		})
	}
}
