// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/groups/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
)

// createTestClientIntegrations creates fake client integrations for testing
// These match the file structure that the tests create
func createTestClientIntegrations() []clientAppConfig {
	return []clientAppConfig{
		{
			ClientType:   ClaudeCode,
			Description:  "Claude Code CLI (Test)",
			SettingsFile: ".claude.json",
			RelPath:      []string{}, // File is directly in home directory
			Extension:    JSON,
		},
		{
			ClientType:   Cursor,
			Description:  "Cursor editor (Test)",
			SettingsFile: ".cursor",
			RelPath:      []string{}, // File is directly in home directory
			Extension:    JSON,
		},
		{
			ClientType:   VSCode,
			Description:  "VS Code (Test)",
			SettingsFile: "settings.json",
			RelPath:      []string{}, // For test simplicity, no nested path
			Extension:    JSON,
		},
	}
}

// createTestConfigProvider creates a config provider for testing with the provided configuration.
func createTestConfigProvider(t *testing.T, cfg *config.Config) (config.Provider, func()) {
	t.Helper()

	// Create a temporary directory for the test
	tempDir := t.TempDir()

	// Create the config directory structure
	configDir := filepath.Join(tempDir, "toolhive")
	err := os.MkdirAll(configDir, 0755)
	require.NoError(t, err)

	// Set up the config file path
	configPath := filepath.Join(configDir, "config.yaml")

	// Create a path-based config provider
	provider := config.NewPathProvider(configPath)

	// Write the config file if one is provided
	if cfg != nil {
		err = provider.UpdateConfig(func(c *config.Config) error { *c = *cfg; return nil })
		require.NoError(t, err)
	}

	return provider, func() {
		// Cleanup is handled by t.TempDir()
	}
}

func TestGetClientStatus(t *testing.T) {
	t.Parallel()

	// Setup a temporary home directory for testing
	tempHome, err := os.MkdirTemp("", "toolhive-test-home")
	require.NoError(t, err)
	defer os.RemoveAll(tempHome)

	// Create mock config with registered clients
	mockConfig := &config.Config{
		Clients: config.Clients{
			RegisteredClients: []string{string(ClaudeCode)},
		},
	}
	configProvider, cleanup := createTestConfigProvider(t, mockConfig)
	defer cleanup()

	// Create a mock Cursor config file
	_, err = os.Create(filepath.Join(tempHome, ".cursor"))
	require.NoError(t, err)

	// Create a mock ClaudeCode config file
	_, err = os.Create(filepath.Join(tempHome, ".claude.json"))
	require.NoError(t, err)

	// Create explicit client integrations for this test to avoid race conditions with global variable
	clientIntegrations := []clientAppConfig{
		{
			ClientType:     ClaudeCode,
			Description:    "Claude Code CLI (Test)",
			SettingsFile:   ".claude.json",
			RelPath:        []string{}, // Empty RelPath means check just the settings file
			Extension:      JSON,
			SupportsSkills: true,
		},
		{
			ClientType:        Cursor,
			Description:       "Cursor editor (Test)",
			SettingsFile:      "mcp.json",
			RelPath:           []string{".cursor"}, // Check .cursor directory
			Extension:         JSON,
			SupportsSkills:    true,
			SkillsGlobalPath:  []string{".cursor", "skills"},
			SkillsProjectPath: []string{".cursor", "skills"},
		},
		{
			ClientType:        VSCode,
			Description:       "Visual Studio Code (Test)",
			SettingsFile:      "mcp.json",
			RelPath:           []string{".config", "Code", "User"}, // This path won't exist in test
			Extension:         JSON,
			SupportsSkills:    true,
			SkillsGlobalPath:  []string{".copilot", "skills"},
			SkillsProjectPath: []string{".github", "skills"},
		},
	}

	// Use ClientManager with test dependencies - no groups manager to avoid system dependencies
	manager := NewTestClientManager(tempHome, nil, clientIntegrations, configProvider)
	statuses, err := manager.GetClientStatus(context.Background())
	require.NoError(t, err)
	require.NotNil(t, statuses)

	// Create a map for easier testing
	statusMap := make(map[ClientApp]ClientAppStatus)
	for _, status := range statuses {
		statusMap[status.ClientType] = status
	}

	claudeStatus, exists := statusMap[ClaudeCode]
	assert.True(t, exists)
	assert.True(t, claudeStatus.Installed)
	assert.True(t, claudeStatus.Registered)
	assert.True(t, claudeStatus.SupportsSkills)

	cursorStatus, exists := statusMap[Cursor]
	assert.True(t, exists)
	assert.True(t, cursorStatus.Installed)
	assert.False(t, cursorStatus.Registered)
	assert.True(t, cursorStatus.SupportsSkills)

	vscodeStatus, exists := statusMap[VSCode]
	assert.True(t, exists)
	assert.False(t, vscodeStatus.Installed)
	assert.False(t, vscodeStatus.Registered)
	assert.True(t, vscodeStatus.SupportsSkills)
}

func TestGetClientStatus_Sorting(t *testing.T) {
	t.Parallel()

	// Setup a temporary home directory for testing
	tempHome, err := os.MkdirTemp("", "toolhive-test-home")
	require.NoError(t, err)
	defer os.RemoveAll(tempHome)

	// Create mock config with no registered clients
	mockConfig := &config.Config{
		Clients: config.Clients{
			RegisteredClients: []string{},
		},
	}
	configProvider, cleanup := createTestConfigProvider(t, mockConfig)
	defer cleanup()

	// Use fake test data instead of real client integrations to avoid race conditions
	testClientIntegrations := createTestClientIntegrations()

	// Use ClientManager with test dependencies - no groups manager to avoid system dependencies
	manager := NewTestClientManager(tempHome, nil, testClientIntegrations, configProvider)
	statuses, err := manager.GetClientStatus(context.Background())
	require.NoError(t, err)
	require.NotNil(t, statuses)
	require.Greater(t, len(statuses), 1, "Need at least 2 clients to test sorting")

	// Verify that the statuses are sorted alphabetically by ClientType
	for i := 1; i < len(statuses); i++ {
		prevClient := string(statuses[i-1].ClientType)
		currClient := string(statuses[i].ClientType)
		assert.True(t, prevClient < currClient,
			"Client statuses should be sorted alphabetically: %s should come before %s",
			prevClient, currClient)
	}
}

func TestIsClientInstalled(t *testing.T) {
	t.Parallel()

	tempHome := t.TempDir()

	// Create a .claude.json file (simulates ClaudeCode installed)
	_, err := os.Create(filepath.Join(tempHome, ".claude.json"))
	require.NoError(t, err)

	// Create a .cursor directory (simulates Cursor installed via RelPath)
	err = os.Mkdir(filepath.Join(tempHome, ".cursor"), 0700)
	require.NoError(t, err)

	// VSCode path (.config/Code/User) is intentionally not created

	// Qoder resolves via PlatformPrefix only (empty RelPath). Resolve its
	// directory for the current OS and create it to simulate an install.
	qoderPlatformPrefix := map[Platform][]string{
		PlatformDarwin:  {".qoder"},
		PlatformLinux:   {".qoder"},
		PlatformWindows: {"AppData", "Roaming", "Qoder", "SharedClientCache"},
	}
	qoderDir := buildConfigDirectoryPath([]string{}, qoderPlatformPrefix, []string{tempHome})
	err = os.MkdirAll(qoderDir, 0700)
	require.NoError(t, err)

	clientIntegrations := []clientAppConfig{
		{
			ClientType:   ClaudeCode,
			SettingsFile: ".claude.json",
			RelPath:      []string{}, // file directly in home dir
		},
		{
			ClientType:   Cursor,
			SettingsFile: "mcp.json",
			RelPath:      []string{".cursor"}, // directory in home dir
		},
		{
			ClientType:   VSCode,
			SettingsFile: "mcp.json",
			RelPath:      []string{".config", "Code", "User"}, // not created
		},
		{
			// PlatformPrefix-only client whose directory is present
			ClientType:     Qoder,
			SettingsFile:   "mcp.json",
			PlatformPrefix: qoderPlatformPrefix,
		},
		{
			// PlatformPrefix-only client whose directory is absent
			ClientType:   ClientApp("qoder-missing"),
			SettingsFile: "mcp.json",
			PlatformPrefix: map[Platform][]string{
				PlatformDarwin:  {".qoder-missing"},
				PlatformLinux:   {".qoder-missing"},
				PlatformWindows: {"AppData", "Roaming", "QoderMissing", "SharedClientCache"},
			},
		},
		{
			// unknown client, no config
			ClientType:   ClientApp("nonexistent"),
			SettingsFile: "settings.json",
			RelPath:      []string{".nonexistent"},
		},
	}

	manager := NewTestClientManager(tempHome, nil, clientIntegrations, nil)

	tests := []struct {
		name       string
		clientType ClientApp
		want       bool
	}{
		{name: "ClaudeCode settings file present", clientType: ClaudeCode, want: true},
		{name: "Cursor directory present", clientType: Cursor, want: true},
		{name: "VSCode directory absent", clientType: VSCode, want: false},
		{name: "PlatformPrefix-only directory present", clientType: Qoder, want: true},
		{name: "PlatformPrefix-only directory absent", clientType: ClientApp("qoder-missing"), want: false},
		{name: "client not in integrations", clientType: ClientApp("not-registered"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, manager.IsClientInstalled(tt.clientType))
		})
	}
}

func TestGetClientStatus_WithGroups(t *testing.T) {
	t.Parallel()

	// Set up a temporary home directory for testing (for dependency injection only)
	tempHome := t.TempDir()

	// Create mock client config files
	_, err := os.Create(filepath.Join(tempHome, ".cursor"))
	require.NoError(t, err)

	_, err = os.Create(filepath.Join(tempHome, ".claude.json"))
	require.NoError(t, err)

	// Create a mock groups manager instead of a real one to avoid modifying host configuration
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockGroupManager := mocks.NewMockManager(ctrl)

	// Set up mock expectations
	ctx := context.Background()
	mockGroups := []*groups.Group{
		{
			Name:              "test-dev-group",
			RegisteredClients: []string{string(ClaudeCode), string(Cursor)},
		},
	}

	mockGroupManager.EXPECT().List(ctx).Return(mockGroups, nil).AnyTimes()

	// Now test GetClientStatus using ClientManager with dependency injection
	// Use explicit client integrations for this test to avoid race conditions with global variable
	clientIntegrations := []clientAppConfig{
		{
			ClientType:   ClaudeCode,
			Description:  "Claude Code CLI (Test)",
			SettingsFile: ".claude.json",
			RelPath:      []string{}, // Empty RelPath means check just the settings file
			Extension:    JSON,
		},
		{
			ClientType:   Cursor,
			Description:  "Cursor editor (Test)",
			SettingsFile: "mcp.json",
			RelPath:      []string{".cursor"}, // Check .cursor directory
			Extension:    JSON,
		},
	}

	// Create a test config provider instead of using the default one
	testConfig := &config.Config{
		Clients: config.Clients{
			RegisteredClients: []string{}, // Empty to test group-based registration
		},
	}
	configProvider, cleanup := createTestConfigProvider(t, testConfig)
	defer cleanup()

	manager := NewTestClientManager(tempHome, mockGroupManager, clientIntegrations, configProvider)
	statuses, err := manager.GetClientStatus(ctx)
	require.NoError(t, err)
	require.NotNil(t, statuses)

	// Create a map for easier testing
	statusMap := make(map[ClientApp]ClientAppStatus)
	for _, status := range statuses {
		statusMap[status.ClientType] = status
	}

	// ClaudeCode should be registered (from groups) and installed
	claudeStatus, exists := statusMap[ClaudeCode]
	assert.True(t, exists)
	assert.True(t, claudeStatus.Installed)
	assert.True(t, claudeStatus.Registered, "ClaudeCode should be registered via groups")

	// Cursor should be registered (from groups) and installed
	cursorStatus, exists := statusMap[Cursor]
	assert.True(t, exists)
	assert.True(t, cursorStatus.Installed)
	assert.True(t, cursorStatus.Registered, "Cursor should be registered via groups")
}

func TestQoderConfigPathsResolveCorrectly(t *testing.T) {
	t.Parallel()

	cfg := NewTestClientManager(t.TempDir(), nil, supportedClientIntegrations, nil).lookupClientAppConfig(Qoder)
	require.NotNil(t, cfg, "Qoder config should exist")
	require.Empty(t, cfg.RelPath, "Qoder uses PlatformPrefix only")

	home := t.TempDir()

	// The documented Qoder config locations (verified on a real install):
	//   macOS/Linux: ~/.qoder/mcp.json
	//   Windows:     %APPDATA%\Qoder\SharedClientCache\mcp.json
	expected := map[Platform]string{
		PlatformDarwin:  filepath.Join(home, ".qoder"),
		PlatformLinux:   filepath.Join(home, ".qoder"),
		PlatformWindows: filepath.Join(home, "AppData", "Roaming", "Qoder", "SharedClientCache"),
	}

	want, ok := expected[Platform(runtime.GOOS)]
	require.True(t, ok, "Qoder config must define a PlatformPrefix for the current platform")

	got := buildConfigDirectoryPath(cfg.RelPath, cfg.PlatformPrefix, []string{home})
	assert.Equal(t, want, got)
}

func TestKiloConfigPathsResolveCorrectly(t *testing.T) {
	t.Parallel()

	cfg := NewTestClientManager(t.TempDir(), nil, supportedClientIntegrations, nil).lookupClientAppConfig(Kilo)
	require.NotNil(t, cfg, "Kilo config should exist")
	require.Empty(t, cfg.PlatformPrefix, "Kilo uses a cross-platform RelPath")
	require.Equal(t, []string{".config", "kilo"}, cfg.RelPath, "Kilo config dir is .config/kilo on all platforms")

	home := t.TempDir()

	// Kilo's global config lives at ~/.config/kilo/kilo.jsonc on every platform.
	wantDir := filepath.Join(home, ".config", "kilo")
	gotDir := buildConfigDirectoryPath(cfg.RelPath, cfg.PlatformPrefix, []string{home})
	assert.Equal(t, wantDir, gotDir)

	wantFile := filepath.Join(wantDir, "kilo.jsonc")
	gotFile := buildConfigFilePath(cfg.SettingsFile, cfg.RelPath, cfg.PlatformPrefix, []string{home})
	assert.Equal(t, wantFile, gotFile)
}

func TestAntigravityConfigPathsResolveCorrectly(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cm := NewTestClientManagerWithHome(home)
	cfg := cm.lookupClientAppConfig(Antigravity)
	require.NotNil(t, cfg, "Antigravity config should exist")

	// The Antigravity App, IDE, and CLI (agy) share one global MCP config
	// file and one global skills directory under ~/.gemini/config.
	gotMCPDir := buildConfigDirectoryPath(cfg.RelPath, cfg.PlatformPrefix, []string{home})
	assert.Equal(t, filepath.Join(home, ".gemini", "config"), gotMCPDir)
	assert.Equal(t, "mcp_config.json", cfg.SettingsFile)

	gotUserSkill, err := cm.GetSkillPath(Antigravity, "my-skill", skills.ScopeUser, "")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, ".gemini", "config", "skills", "my-skill"), gotUserSkill)

	projectRoot := t.TempDir()
	gotProjectSkill, err := cm.GetSkillPath(Antigravity, "my-skill", skills.ScopeProject, projectRoot)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(projectRoot, ".agents", "skills", "my-skill"), gotProjectSkill)
}
