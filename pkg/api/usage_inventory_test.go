// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/gofrs/flock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/config"
	configmocks "github.com/stacklok/toolhive/pkg/config/mocks"
	"github.com/stacklok/toolhive/pkg/plugins"
	pluginsmocks "github.com/stacklok/toolhive/pkg/plugins/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
)

func TestInventorySnapshot(t *testing.T) {
	t.Parallel()

	installedSkills := []skills.InstalledSkill{
		{Status: skills.InstallStatusInstalled, Clients: []string{"claude-code", "cursor"}},
		// Unknown clients become "other", and are counted once per install.
		{Status: skills.InstallStatusInstalled, Clients: []string{"claude-code", "my-fork", "another-fork"}},
		{Status: skills.InstallStatusPending, Clients: []string{"claude-code"}},
		{Status: skills.InstallStatusFailed, Clients: []string{"cursor"}},
	}
	installedPlugins := []plugins.InstalledPlugin{
		{Status: plugins.InstallStatusInstalled, Clients: []string{"codex"}},
		{Status: plugins.InstallStatusPending, Clients: []string{"claude-code"}},
	}
	listErr := errors.New("store unavailable")

	tests := []struct {
		name      string
		skillsErr error
		pluginErr error
		want      usagemetrics.Inventory
		wantErr   string
	}{
		{
			name: "counts installed skills and plugins per client",
			want: usagemetrics.Inventory{
				Skills:          2,
				Plugins:         1,
				SkillsByClient:  map[string]int64{"claude-code": 2, "cursor": 1, usagemetrics.ValueOther: 1},
				PluginsByClient: map[string]int64{"codex": 1},
			},
		},
		{name: "skill list error", skillsErr: listErr, wantErr: "listing skills"},
		{name: "plugin list error", pluginErr: listErr, wantErr: "listing plugins"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			skillSvc := skillsmocks.NewMockSkillService(ctrl)
			pluginSvc := pluginsmocks.NewMockPluginService(ctrl)

			skillSvc.EXPECT().List(gomock.Any(), skills.ListOptions{}).Return(installedSkills, tt.skillsErr)
			if tt.skillsErr == nil {
				pluginSvc.EXPECT().List(gomock.Any(), plugins.ListOptions{}).Return(installedPlugins, tt.pluginErr)
			}

			got, err := inventorySnapshot(skillSvc, pluginSvc)(context.Background())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDisabledInConfigFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content *string // nil means the file does not exist
		want    bool
	}{
		{name: "missing file sets no opt-out", want: false},
		{name: "opted out", content: ptr("disable_usage_metrics: true\n"), want: true},
		{name: "not opted out", content: ptr("registry_url: \"\"\n"), want: false},
		{name: "unparsable file counts as opted out", content: ptr("disable_usage_metrics: [\n"), want: true},
		// A save truncates before writing, so an empty file may be one mid-write.
		{name: "empty file counts as opted out", content: ptr(""), want: true},
		{name: "blank file counts as opted out", content: ptr("\n  \n"), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tt.content != nil {
				require.NoError(t, os.WriteFile(path, []byte(*tt.content), 0o600))
			}

			assert.Equal(t, tt.want, disabledInConfigFile(path))

			// The check must never create or rewrite the config file.
			data, err := os.ReadFile(path)
			if tt.content == nil {
				assert.ErrorIs(t, err, fs.ErrNotExist)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, *tt.content, string(data))
			// The lock file is removed once the read is done.
			assert.NoFileExists(t, path+".lock")
		})
	}
}

func TestDisabledInConfigFileWaitsForWriterLock(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("registry_url: \"\"\n"), 0o600))

	// Hold the lock config.UpdateConfigAtPath takes while writing.
	writer := flock.New(path + ".lock")
	locked, err := writer.TryLock()
	require.NoError(t, err)
	require.True(t, locked)
	t.Cleanup(func() { _ = writer.Unlock() })

	assert.True(t, disabledInConfigFile(path),
		"a config that is being written cannot rule out an opt-out")

	require.NoError(t, writer.Unlock())
	assert.False(t, disabledInConfigFile(path))
}

func TestConfigDisablesUsageMetrics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{name: "provider opts out", cfg: &config.Config{DisableUsageMetrics: true}, want: true},
		{name: "provider does not opt out", cfg: &config.Config{}, want: false},
		{name: "provider without config counts as opted out", cfg: nil, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider := configmocks.NewMockProvider(gomock.NewController(t))
			provider.EXPECT().GetConfig().Return(tt.cfg)

			// The file is not consulted when a custom provider is registered.
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("disable_usage_metrics: false\n"), 0o600))

			assert.Equal(t, tt.want, configDisablesUsageMetrics(provider, path))
		})
	}

	t.Run("default provider reads the file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte("disable_usage_metrics: true\n"), 0o600))

		assert.True(t, configDisablesUsageMetrics(config.NewDefaultProvider(), path))
	})
}

func ptr(s string) *string { return &s }
