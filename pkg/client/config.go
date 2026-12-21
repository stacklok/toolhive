// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package client provides utilities for managing client configurations
// and interacting with MCP servers.
package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/llmgateway"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// defaultURLFieldName is the default URL field name used when no specific mapping exists
const defaultURLFieldName = "url"

const httpTransportLabel = "http"
const skillsDirName = "skills"

// ClientApp is an enum of MCP-capable AI clients (IDEs, editors, and coding tools).
// Only clients that support MCP registration appear here; LLM-gateway-only
// tools (e.g. Xcode) are represented by the separate LLMClientApp type so
// that code generators (swag) do not include them in the MCP API enum.
//
//nolint:revive // ClientApp is intentionally named for clarity across packages
type ClientApp string

// LLMClientApp identifies tools that support the LLM gateway but do not
// support MCP client registration (e.g. GitHub Copilot for Xcode).
// Keeping this type separate from ClientApp prevents swag from including
// these tools in the MCP API ClientApp enum.
type LLMClientApp string

const (
	// RooCode represents the Roo Code extension for VS Code.
	RooCode ClientApp = "roo-code"
	// Cline represents the Cline extension for VS Code.
	Cline ClientApp = "cline"
	// Cursor represents the Cursor editor.
	Cursor ClientApp = "cursor"
	// VSCodeInsider represents the VS Code Insiders editor.
	VSCodeInsider ClientApp = "vscode-insider"
	// VSCode represents the standard VS Code editor.
	VSCode ClientApp = "vscode"
	// ClaudeCode represents the Claude Code CLI.
	ClaudeCode ClientApp = "claude-code"
	// Windsurf represents the Windsurf IDE.
	Windsurf ClientApp = "windsurf"
	// WindsurfJetBrains represents the Windsurf plugin for JetBrains.
	WindsurfJetBrains ClientApp = "windsurf-jetbrains"
	// AmpCli represents the Sourcegraph Amp CLI.
	AmpCli ClientApp = "amp-cli"
	// LMStudio represents the LM Studio application.
	LMStudio ClientApp = "lm-studio"
	// Goose represents the Goose AI agent.
	Goose ClientApp = "goose"
	// Trae represents the Trae IDE.
	Trae ClientApp = "trae"
	// Continue represents the Continue.dev IDE plugins.
	Continue ClientApp = "continue"
	// OpenCode represents the OpenCode editor.
	OpenCode ClientApp = "opencode"
	// Kiro represents the Kiro AI IDE.
	Kiro ClientApp = "kiro"
	// Antigravity represents Google Antigravity: the App, the IDE, and the
	// Antigravity CLI (agy), which share one MCP config and skills layout.
	Antigravity ClientApp = "antigravity"
	// Zed represents the Zed editor.
	Zed ClientApp = "zed"
	// GeminiCli represents the Google Gemini CLI.
	GeminiCli ClientApp = "gemini-cli"
	// VSCodeServer represents Microsoft's VS Code Server (remote development).
	VSCodeServer ClientApp = "vscode-server"
	// MistralVibe represents the Mistral Vibe IDE.
	MistralVibe ClientApp = "mistral-vibe"
	// Codex represents the OpenAI Codex CLI and desktop app.
	Codex ClientApp = "codex"
	// KimiCli represents the Kimi Code CLI.
	KimiCli ClientApp = "kimi-cli"
	// Factory represents the Factory.ai Droid CLI.
	Factory ClientApp = "factory"
	// CopilotCli represents the GitHub Copilot CLI.
	CopilotCli ClientApp = "copilot-cli"
	// Qoder represents the Qoder IDE.
	Qoder ClientApp = "qoder"
	// Pi represents the Pi coding agent.
	Pi ClientApp = "pi"
	// T3Code represents T3 Code.
	T3Code ClientApp = "t3-code"
)

const (
	// Xcode represents GitHub Copilot for Xcode.
	// Xcode does not support MCP; it is an LLM-gateway-only tool.
	// It is declared as LLMClientApp (not ClientApp) so that code generators
	// such as swag do not include "xcode" in the MCP API ClientApp enum.
	Xcode LLMClientApp = "xcode"

	// ClaudeDesktop represents the Claude Desktop app configured for LLM gateway
	// routing via its "third-party inference" surface. ToolHive workloads are not
	// registered with it (remote MCP servers are added with "thv client
	// connector" instead), so it is declared as LLMClientApp — same rationale as
	// Xcode above.
	ClaudeDesktop LLMClientApp = "claude-desktop"
)

// Extension is extension of the client config file.
type Extension string

const (
	// JSON represents a JSON extension.
	JSON Extension = "json"
	// YAML represents a YAML extension.
	YAML Extension = "yaml"
	// TOML represents a TOML extension.
	TOML Extension = "toml"
)

// YAMLStorageType represents how servers are stored in YAML configuration files.
type YAMLStorageType string

const (
	// YAMLStorageTypeMap represents servers stored as a map with server names as keys.
	YAMLStorageTypeMap YAMLStorageType = "map"
	// YAMLStorageTypeArray represents servers stored as an array of objects.
	YAMLStorageTypeArray YAMLStorageType = "array"
)

// TOMLStorageType represents how servers are stored in TOML configuration files.
type TOMLStorageType string

const (
	// TOMLStorageTypeMap represents servers stored as nested tables [section.servername].
	// Example: [mcp_servers.myserver]
	TOMLStorageTypeMap TOMLStorageType = "map"
	// TOMLStorageTypeArray represents servers stored as array of tables [[section]].
	// Example: [[mcp_servers]]
	TOMLStorageTypeArray TOMLStorageType = "array"
)

// Platform represents a runtime.GOOS value used as a key in platform-specific path maps.
type Platform string

const (
	// PlatformLinux is the Linux platform.
	PlatformLinux Platform = "linux"
	// PlatformDarwin is the macOS platform.
	PlatformDarwin Platform = "darwin"
	// PlatformWindows is the Windows platform.
	PlatformWindows Platform = "windows"
)

// LLMGatewayKeySpec describes a single JSON key to patch when configuring
// (or reverting) LLM gateway access for a tool. JSONPointer is an RFC 6901
// path (e.g. "/apiKeyHelper" or "/env/ANTHROPIC_BASE_URL"). Dots in flat
// top-level key names (e.g. "/cursor.general.openAIBaseURL") are treated as
// literals by hujson.Patch.
//
// Exactly one of ValueField or Literal must be set:
//   - ValueField names which ApplyConfig field to write. Valid values:
//     "GatewayURL", "AnthropicBaseURL", "ProxyBaseURL", "ProxyOrigin",
//     "TokenHelperCommand", "PlaceholderAPIKey", "ClaudeCodeHelperTTLMillis",
//     "NodeTLSRejectUnauthorized", "PromptCacheTTL",
//     "PromptCache1HLegacy",
//     "BedrockDisableExperimentalBetas", "BedrockHaikuModel",
//     "BedrockOpusModel", "BedrockSonnetModel", "BedrockFableModel". An unrecognised ValueField is
//     a programming error and causes ConfigureLLMGateway to return an error.
//   - Literal is written verbatim into the settings key (e.g. a fixed auth
//     type string). Use Literal instead of ValueField for constant values so
//     that typos in ValueField are caught as errors rather than silently
//     written as unexpected strings.
//
// ClearWhenEmpty: when true and the resolved value is empty, the key is
// removed from the settings file rather than skipped. Use for conditional
// keys like NODE_TLS_REJECT_UNAUTHORIZED that must be cleaned up when the
// flag is cleared. Ignored when Literal is set (literals are never empty).
type LLMGatewayKeySpec struct {
	JSONPointer string // RFC 6901 path
	// ValueField: "GatewayURL" | "AnthropicBaseURL" | "ProxyBaseURL" | "ProxyOrigin" |
	// "TokenHelperCommand" | "PlaceholderAPIKey" | "ClaudeCodeHelperTTLMillis" |
	// "NodeTLSRejectUnauthorized" | "PromptCacheTTL" | "PromptCache1HLegacy" |
	// "BedrockDisableExperimentalBetas" | "BedrockHaikuModel" |
	// "BedrockOpusModel" | "BedrockSonnetModel" | "BedrockFableModel"
	ValueField     string
	Literal        string // constant value written verbatim; mutually exclusive with ValueField
	ClearWhenEmpty bool   // remove the key when the resolved value is empty (ignored for Literal)
}

// LLMEnvFileKeySpec describes a single KEY=value entry to write to a dotenv
// file when configuring (or reverting) LLM gateway access for a tool.
//
// Exactly one of ValueField or Literal must be set. ValueField semantics are
// identical to LLMGatewayKeySpec.ValueField.
type LLMEnvFileKeySpec struct {
	// Name is the environment variable name (e.g. "GEMINI_API_KEY").
	Name string
	// ValueField names which ApplyConfig field to resolve. Valid values are the
	// same as LLMGatewayKeySpec.ValueField. Mutually exclusive with Literal.
	ValueField string
	// Literal is written verbatim as the variable value. Mutually exclusive with ValueField.
	Literal string
}

// clientAppConfig represents a configuration path for a supported MCP client.
type clientAppConfig struct {
	ClientType  ClientApp
	Description string
	// Deprecated marks a client integration whose upstream tool is no longer
	// maintained. Deprecated clients still function but are flagged in the CLI
	// client list and trigger a warning when registered or removed.
	Deprecated bool
	// DeprecationMessage is the full warning text shown to users (on stderr)
	// when they touch a deprecated client. Only set when Deprecated is true.
	DeprecationMessage            string
	RelPath                       []string
	SettingsFile                  string
	PlatformPrefix                map[Platform][]string
	MCPServersPathPrefix          string
	Extension                     Extension
	SupportedTransportTypesMap    map[types.TransportType]string // stdio mapped to streamable-http (SSE deprecated)
	IsTransportTypeFieldSupported bool
	// MCPServersUrlLabelMap maps transport type to URL field name (e.g., "url", "serverUrl", "httpUrl")
	MCPServersUrlLabelMap map[types.TransportType]string
	// YAML-specific configuration (only used when Extension == YAML)
	YAMLStorageType     YAMLStorageType // How servers are stored in YAML (map or array)
	YAMLIdentifierField string          // For array type: field name that identifies the server
	YAMLDefaults        map[string]any  // Default values to add to entries
	// TOML-specific configuration (only used when Extension == TOML)
	TOMLStorageType TOMLStorageType // How servers are stored in TOML (map or array)
	// ConfigDirEnvVar names an environment variable that, when set, relocates
	// the client's config directory. It replaces the home-relative directory
	// holding SettingsFile and LLMSettingsFile (plus ConfigDirEnvVarSubPath
	// when set), and the global skills directory becomes
	// <dir>/<subpath...>/skills. A leading "~" expands to the home directory
	// and a relative value resolves against the working directory.
	ConfigDirEnvVar string
	// ConfigDirEnvVarSubPath holds optional path segments appended beneath the
	// directory named by ConfigDirEnvVar when the env var points to an app
	// home rather than the settings subdirectory itself (e.g. T3CODE_HOME ->
	// <dir>/userdata).
	ConfigDirEnvVarSubPath []string
	// ValidateServerName, when non-nil, validates an MCP server key before
	// writing it to the client's configuration file. Returning an error
	// wrapping ErrIncompatibleServerName prevents writing keys that the client
	// would reject (e.g. breaking whole-file settings decoding).
	ValidateServerName func(string) error
	// Skill-specific configuration
	SupportsSkills    bool     // Whether this client supports skills
	SkillsGlobalPath  []string // Path segments for global skills dir (from home dir)
	SkillsProjectPath []string // Path segments for project-local skills dir (from project root)
	// SkillsPlatformPrefix maps Platform values to path segments inserted between
	// home dir and SkillsGlobalPath. Needed for clients following platform conventions
	// (e.g., XDG ~/.config/ on Linux/macOS).
	// If nil or missing an entry for the current OS, no prefix is added.
	SkillsPlatformPrefix map[Platform][]string
	// Plugin-specific configuration
	SupportsPlugins    bool     // Whether this client supports plugins
	PluginsGlobalPath  []string // Path segments for global plugins dir (from home dir)
	PluginsProjectPath []string // Path segments for project-local plugins dir (from project root)
	// PluginsPlatformPrefix maps Platform values to path segments inserted between
	// home dir and PluginsGlobalPath. Same semantics as SkillsPlatformPrefix.
	// If nil or missing an entry for the current OS, no prefix is added.
	PluginsPlatformPrefix map[Platform][]string
	// ReservedPluginNames lists plugin names GetPluginPath refuses for this
	// client, at every scope, because their directory would collide with
	// another client's plugin storage.
	ReservedPluginNames []string
	// LLM gateway configuration ─────────────────────────────────────────────
	// LLMGatewayMode identifies the gateway integration strategy (direct token
	// helper, proxy, credential helper, or Codex auth), or "" when unsupported.
	LLMGatewayMode string
	// LLMBinaryName is the executable name looked up via exec.LookPath to
	// confirm the tool is actually installed (not just a leftover config
	// directory). Leave empty for tools that are not on $PATH (e.g. macOS
	// GUI apps).
	LLMBinaryName string
	// LLMGatewayOnly marks tools that support LLM gateway but not MCP (e.g. Xcode).
	// Entries with this flag are excluded from the MCP client list.
	LLMGatewayOnly bool
	// LLMSettingsFile is the filename of the settings file to patch for LLM
	// gateway (may differ from SettingsFile used for MCP).
	LLMSettingsFile string
	// LLMSettingsRelPath is the path segments from home dir + platform prefix
	// to the directory containing LLMSettingsFile.
	LLMSettingsRelPath []string
	// LLMSettingsPlatformPrefix maps Platform to path segments prepended before
	// LLMSettingsRelPath (same semantics as PlatformPrefix).
	LLMSettingsPlatformPrefix map[Platform][]string
	// LLMGatewayKeys lists the JSON Pointer paths and value-field mappings to
	// apply when setting up (or reverting) LLM gateway access.
	LLMGatewayKeys []LLMGatewayKeySpec
	// LLMEnvFileRelPath is the path segments from home dir to the directory
	// containing the .env file to manage for LLM gateway (e.g. []string{".gemini"}).
	// Empty means this client has no .env file to manage.
	LLMEnvFileRelPath []string
	// LLMEnvFileName is the filename of the .env file (e.g. ".env").
	LLMEnvFileName string
	// LLMEnvFileKeys lists the key=value entries to write to the .env file when
	// setting up (or reverting) LLM gateway access.
	LLMEnvFileKeys []LLMEnvFileKeySpec
	// LLMDetectRelPath and LLMDetectPlatformPrefix locate a directory whose
	// existence indicates the tool is installed. Used for GUI apps that are not
	// on $PATH (LLMBinaryName is empty) and whose LLM settings directory does not
	// exist until first configured — so the settings dir cannot be the detection
	// signal. When set, DetectedLLMGatewayClients checks this directory instead of
	// the settings directory. Resolved with the same semantics as
	// LLMSettingsRelPath / LLMSettingsPlatformPrefix.
	LLMDetectRelPath        []string
	LLMDetectPlatformPrefix map[Platform][]string
	// LLMInstalledDetector is an optional per-client detection hook that runs
	// in addition to the shared settings-dir + binary-on-PATH check. Used by
	// clients that have installation evidence beyond the CLI (e.g. Codex's
	// desktop app). When set, the client is considered installed if either
	// the shared check or this hook returns true. The hook must be set at
	// construction time (NewClientManager), not in static config.
	LLMInstalledDetector func() (bool, error)
	// LLMManagedProfileDomain is the macOS managed-preferences plist domain
	// (e.g. "com.anthropic.claudefordesktop.plist") that, when present, overrides
	// the client's local config. Setup warns when detected. Empty when the client
	// has no managed-profile surface.
	LLMManagedProfileDomain string
	// LLMManagedSettingsRelPath is the path segments, under /etc, of the Linux
	// managed settings file (e.g. claude-desktop/managed-settings.json) that,
	// when present, overrides the client's local config. Setup warns when
	// detected. Empty when the client has no Linux managed-settings surface.
	LLMManagedSettingsRelPath []string
}

// extractServersKeyFromConfig extracts the servers key from MCPServersPathPrefix
// by removing the leading "/" (e.g., "/mcpServers" -> "mcpServers").
func extractServersKeyFromConfig(cfg *clientAppConfig) string {
	return strings.TrimPrefix(cfg.MCPServersPathPrefix, "/")
}

// extractURLLabelFromConfig extracts the URL field label from MCPServersUrlLabelMap.
// It checks transport types in priority order: StreamableHTTP, then Stdio.
// Returns defaultURLFieldName if no mapping is found.
func extractURLLabelFromConfig(cfg *clientAppConfig) string {
	if cfg.MCPServersUrlLabelMap != nil {
		if label, ok := cfg.MCPServersUrlLabelMap[types.TransportTypeStreamableHTTP]; ok {
			return label
		}
		if label, ok := cfg.MCPServersUrlLabelMap[types.TransportTypeStdio]; ok {
			return label
		}
	}
	return defaultURLFieldName
}

var (
	// ErrConfigFileNotFound is returned when a client configuration file is not found
	ErrConfigFileNotFound = fmt.Errorf("client config file not found")
	// ErrUnsupportedClientType is returned when an unsupported client type is provided
	ErrUnsupportedClientType = fmt.Errorf("unsupported client type")
	// ErrIncompatibleServerName is returned when a workload name violates a
	// client's MCP server naming constraints.
	ErrIncompatibleServerName = fmt.Errorf("server name is incompatible with client")
)

var supportedClientIntegrations = []clientAppConfig{
	{
		ClientType:  RooCode,
		Description: "VS Code Roo Code extension",
		Deprecated:  true,
		DeprecationMessage: "The Roo Code VS Code extension has been discontinued (last release May 15, 2026)\n" +
			"and its repository has been archived. Support for this client will be removed in a\n" +
			"future ToolHive release. The Roo Code team recommends migrating to Cline:\n" +
			"  thv client register cline",
		SettingsFile: "mcp_settings.json",
		RelPath: []string{
			"Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings",
		},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		MCPServersPathPrefix: "/mcpServers",
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "streamable-http",
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: "streamable-http",
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".roo", skillsDirName},
		SkillsProjectPath: []string{".roo", skillsDirName},
	},
	{
		ClientType:   Cline,
		Description:  "VS Code Cline extension",
		SettingsFile: "cline_mcp_settings.json",
		RelPath: []string{
			"Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings",
		},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		MCPServersPathPrefix: "/mcpServers",
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "streamableHttp",
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: "streamableHttp",
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".cline", skillsDirName},
		SkillsProjectPath: []string{".cline", skillsDirName},
	},
	{
		ClientType:   VSCodeInsider,
		Description:  "Visual Studio Code Insiders",
		SettingsFile: "mcp.json",
		RelPath: []string{
			"Code - Insiders", "User",
		},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		MCPServersPathPrefix: "/servers",
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".copilot", skillsDirName},
		SkillsProjectPath: []string{".github", skillsDirName},
		// VS Code reads custom LLM provider groups from chatLanguageModels.json.
		LLMGatewayMode:     llmgateway.ModeVSCode,
		LLMSettingsFile:    "chatLanguageModels.json",
		LLMSettingsRelPath: []string{"Code - Insiders", "User"},
		LLMSettingsPlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
	},
	{
		ClientType:   VSCode,
		Description:  "Visual Studio Code",
		SettingsFile: "mcp.json",
		RelPath: []string{
			"Code", "User",
		},
		MCPServersPathPrefix: "/servers",
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		Extension: JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".copilot", skillsDirName},
		SkillsProjectPath: []string{".github", skillsDirName},
		// VS Code reads custom LLM provider groups from chatLanguageModels.json.
		LLMGatewayMode:     llmgateway.ModeVSCode,
		LLMSettingsFile:    "chatLanguageModels.json",
		LLMSettingsRelPath: []string{"Code", "User"},
		LLMSettingsPlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
	},
	{
		ClientType:           Cursor,
		Description:          "Cursor editor",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".cursor"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		// Adding type field is not explicitly required though, Cursor auto-detects and is able to
		// connect to both sse and streamable-http types
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".cursor", skillsDirName},
		SkillsProjectPath: []string{".cursor", skillsDirName},
		// LLM gateway: patches the editor settings.json (different from the MCP mcp.json)
		LLMGatewayMode:     llmgateway.ModeProxy,
		LLMSettingsFile:    "settings.json",
		LLMSettingsRelPath: []string{"Cursor", "User"},
		LLMSettingsPlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		LLMGatewayKeys: []LLMGatewayKeySpec{
			{JSONPointer: "/cursor.general.openAIBaseURL", ValueField: "ProxyBaseURL"},
			{JSONPointer: "/cursor.general.openAIAPIKey", ValueField: "PlaceholderAPIKey"},
		},
	},
	{
		ClientType:           ClaudeCode,
		Description:          "Claude Code CLI",
		SettingsFile:         ".claude.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:     true,
		SkillsGlobalPath:   []string{".claude", skillsDirName},
		SkillsProjectPath:  []string{".claude", skillsDirName},
		SupportsPlugins:    true,
		PluginsGlobalPath:  []string{".claude", "plugins"},
		PluginsProjectPath: []string{".claude", "plugins"},
		// LLM gateway: patches ~/.claude/settings.json (different from the MCP .claude.json)
		LLMGatewayMode:     llmgateway.ModeDirect,
		LLMBinaryName:      "claude",
		LLMSettingsFile:    "settings.json",
		LLMSettingsRelPath: []string{".claude"},
		LLMGatewayKeys: []LLMGatewayKeySpec{
			{JSONPointer: "/apiKeyHelper", ValueField: "TokenHelperCommand"},
			{JSONPointer: "/env/ANTHROPIC_BASE_URL", ValueField: "AnthropicBaseURL"},
			// Pin the apiKeyHelper re-invocation cadence so it stays below the token
			// source's preemptive refresh window — together they guarantee the helper
			// never returns an about-to-expire token.
			{JSONPointer: "/env/CLAUDE_CODE_API_KEY_HELPER_TTL_MS", ValueField: "ClaudeCodeHelperTTLMillis"},
			// Populate the /model picker from the gateway's GET /v1/models on each
			// startup, so models the gateway adds appear without re-running setup.
			{JSONPointer: "/env/CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY", Literal: "1"},
			// NODE_TLS_REJECT_UNAUTHORIZED is only written when --tls-skip-verify is set.
			// ClearWhenEmpty ensures it is removed when the flag is later cleared.
			{JSONPointer: "/env/NODE_TLS_REJECT_UNAUTHORIZED", ValueField: "NodeTLSRejectUnauthorized", ClearWhenEmpty: true},
			// Current Claude Code versions expose separate controls for the main
			// conversation and auxiliary requests. ENABLE_PROMPT_CACHING_1H is the
			// fallback for versions that predate those per-bucket settings.
			{JSONPointer: "/promptCacheTtl", ValueField: "PromptCacheTTL", ClearWhenEmpty: true},
			{JSONPointer: "/subagentPromptCacheTtl", ValueField: "PromptCacheTTL", ClearWhenEmpty: true},
			{JSONPointer: "/env/ENABLE_PROMPT_CACHING_1H", ValueField: "PromptCache1HLegacy", ClearWhenEmpty: true},
			// Bedrock-compat keys (written only with --bedrock-compat). Bedrock rejects
			// Claude Code's experimental anthropic-beta headers, so betas are disabled;
			// the per-tier model IDs pin Bedrock inference-profile IDs. All use
			// ClearWhenEmpty so a non-Bedrock setup removes the keys a previous
			// Bedrock setup wrote (ApplyConfig.ClearBedrockKeys); without one they
			// are left as the user set them.
			{
				JSONPointer:    "/env/CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
				ValueField:     "BedrockDisableExperimentalBetas",
				ClearWhenEmpty: true,
			},
			{JSONPointer: "/env/ANTHROPIC_DEFAULT_HAIKU_MODEL", ValueField: "BedrockHaikuModel", ClearWhenEmpty: true},
			{JSONPointer: "/env/ANTHROPIC_DEFAULT_OPUS_MODEL", ValueField: "BedrockOpusModel", ClearWhenEmpty: true},
			{JSONPointer: "/env/ANTHROPIC_DEFAULT_SONNET_MODEL", ValueField: "BedrockSonnetModel", ClearWhenEmpty: true},
			{JSONPointer: "/env/ANTHROPIC_DEFAULT_FABLE_MODEL", ValueField: "BedrockFableModel", ClearWhenEmpty: true},
		},
	},
	{
		ClientType:           Windsurf,
		Description:          "Windsurf IDE",
		SettingsFile:         "mcp_config.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".codeium", "windsurf"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "serverUrl",
			types.TransportTypeSSE:            "serverUrl",
			types.TransportTypeStreamableHTTP: "serverUrl",
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".codeium", "windsurf", skillsDirName},
		SkillsProjectPath: []string{".windsurf", skillsDirName},
	},
	{
		ClientType:           WindsurfJetBrains,
		Description:          "Windsurf plugin for JetBrains IDEs",
		SettingsFile:         "mcp_config.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".codeium"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "serverUrl",
			types.TransportTypeSSE:            "serverUrl",
			types.TransportTypeStreamableHTTP: "serverUrl",
		},
	},
	{
		ClientType:           AmpCli,
		Description:          "Sourcegraph Amp CLI",
		SettingsFile:         "settings.json",
		MCPServersPathPrefix: "/amp.mcpServers",
		RelPath:              []string{"amp"},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {".config"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		Extension: JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".agents", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
	},
	{
		ClientType:           LMStudio,
		Description:          "LM Studio application",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".lmstudio"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
	},
	{
		ClientType:           Goose,
		Description:          "Goose AI agent",
		SettingsFile:         "config.yaml",
		MCPServersPathPrefix: "/extensions",
		RelPath:              []string{"goose"},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {".config"},
			PlatformWindows: {"AppData", "Block"},
		},
		Extension: YAML,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "streamable_http",
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: "streamable_http",
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "uri",
			types.TransportTypeSSE:            "uri",
			types.TransportTypeStreamableHTTP: "uri",
		},
		// YAML configuration
		YAMLStorageType: YAMLStorageTypeMap,
		YAMLDefaults: map[string]interface{}{
			"enabled":     true,
			"timeout":     60,
			"description": "",
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".agents", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
	},
	{
		ClientType:           Trae,
		Description:          "Trae IDE",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{"Trae", "User"},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		Extension: JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".agents", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
	},
	{
		ClientType:           Continue,
		Description:          "Continue.dev IDE plugins",
		SettingsFile:         "config.yaml",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".continue"},
		Extension:            YAML,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "streamable-http",
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: "streamable-http",
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		// YAML configuration
		YAMLStorageType:     YAMLStorageTypeArray,
		YAMLIdentifierField: "name",
	},
	{
		ClientType:           OpenCode,
		Description:          "OpenCode editor",
		SettingsFile:         "opencode.json",
		MCPServersPathPrefix: "/mcp",
		RelPath:              []string{".config", "opencode"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "remote", // OpenCode requires "type": "remote" for URL-based servers
			types.TransportTypeSSE:            "remote",
			types.TransportTypeStreamableHTTP: "remote",
		},
		IsTransportTypeFieldSupported: true, // OpenCode requires "type": "remote" for URL-based servers
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{"opencode", skillsDirName},
		SkillsProjectPath: []string{".opencode", skillsDirName},
		SkillsPlatformPrefix: map[Platform][]string{
			PlatformLinux:  {".config"},
			PlatformDarwin: {".config"},
		},
	},
	{
		ClientType:           Kiro,
		Description:          "Kiro AI IDE",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".kiro", "settings"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".kiro", skillsDirName},
		SkillsProjectPath: []string{".kiro", skillsDirName},
	},
	{
		ClientType:  Antigravity,
		Description: "Google Antigravity (App, IDE, CLI)",
		// The Antigravity App, IDE, and CLI (agy) all read global MCP servers
		// from ~/.gemini/config/mcp_config.json. The older
		// ~/.gemini/antigravity/mcp_config.json location is no longer read.
		SettingsFile:                  "mcp_config.json",
		MCPServersPathPrefix:          "/mcpServers",
		RelPath:                       []string{".gemini", "config"},
		Extension:                     JSON,
		IsTransportTypeFieldSupported: false,
		// Antigravity only supports Streamable HTTP for remote servers; an SSE
		// URL written here loads no tools. Skipping unsupported transports is
		// tracked in https://github.com/stacklok/toolhive/issues/7408.
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "serverUrl",
			types.TransportTypeSSE:            "serverUrl",
			types.TransportTypeStreamableHTTP: "serverUrl",
		},
		SupportsSkills: true,
		// Global skills live beside mcp_config.json and are read by the App,
		// IDE, and CLI; workspace skills use <project>/.agents/skills.
		SkillsGlobalPath:  []string{".gemini", "config", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
		SupportsPlugins:   true,
		// Antigravity loads drop-in plugin directories from
		// ~/.gemini/config/plugins/<name> and <project>/.agents/plugins/<name>.
		PluginsGlobalPath:  []string{".gemini", "config", "plugins"},
		PluginsProjectPath: []string{".agents", "plugins"},
		// The project path shares its parent with Codex's marketplace root:
		// <project>/.agents/plugins/toolhive is the Codex adapter's
		// marketplace directory (marketplaceName in pkg/plugins/adapters),
		// holding every Codex plugin. Reserving the name at both scopes keeps
		// install snapshot/restore and uninstall from ever resolving to it.
		ReservedPluginNames: []string{"toolhive"},
	},
	{
		ClientType:           Zed,
		Description:          "Zed editor",
		SettingsFile:         "settings.json",
		MCPServersPathPrefix: "/context_servers",
		RelPath:              []string{"zed"},
		PlatformPrefix: map[Platform][]string{
			PlatformLinux:   {".config"},
			PlatformDarwin:  {".config"},
			PlatformWindows: {"AppData", "Roaming"},
		},
		Extension:                     JSON,
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
	},
	{
		ClientType:           GeminiCli,
		Description:          "Google Gemini CLI",
		SettingsFile:         "settings.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".gemini"},
		Extension:            JSON,
		// Gemini CLI uses different URL fields based on transport type:
		// - SSE transport uses "url" field
		// - Streamable HTTP transport uses "httpUrl" field
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "httpUrl",
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: "httpUrl",
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".agents", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
		// LLM gateway: patches the same settings.json used for MCP.
		// Gemini CLI has no dynamic token-command equivalent, so it uses the
		// proxy path. GOOGLE_GEMINI_BASE_URL is only honoured when
		// security.auth.selectedType is "gemini-api-key" (fixed in
		// gemini-cli v0.40.0, PR #25357); OAuth auth ignores the override.
		//
		// NODE_TLS_REJECT_UNAUTHORIZED is intentionally omitted: in proxy mode
		// the tool connects to the local proxy over plain HTTP, so there is no
		// TLS handshake on that leg. Setting the env var would globally disable
		// TLS verification for all other HTTPS requests the Gemini CLI process
		// makes, which is an unacceptable side-effect.
		LLMGatewayMode:     llmgateway.ModeProxy,
		LLMBinaryName:      "gemini",
		LLMSettingsFile:    "settings.json",
		LLMSettingsRelPath: []string{".gemini"},
		LLMGatewayKeys: []LLMGatewayKeySpec{
			// Force API-key auth so GOOGLE_GEMINI_BASE_URL is respected.
			{JSONPointer: "/security/auth/selectedType", Literal: "gemini-api-key"},
		},
		// Gemini CLI reads GEMINI_API_KEY and GOOGLE_GEMINI_BASE_URL from
		// process.env (not from settings.json), so they are injected via .env.
		LLMEnvFileRelPath: []string{".gemini"},
		LLMEnvFileName:    ".env",
		LLMEnvFileKeys: []LLMEnvFileKeySpec{
			{Name: "GEMINI_API_KEY", Literal: llmPlaceholderAPIKey},
			{Name: "GOOGLE_GEMINI_BASE_URL", ValueField: "ProxyOrigin"},
		},
	},
	{
		ClientType:   VSCodeServer,
		Description:  "Microsoft's VS Code Server (remote development)",
		SettingsFile: "mcp.json",
		RelPath: []string{
			".vscode-server", "data", "User",
		},
		MCPServersPathPrefix: "/servers",
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
	},
	{
		ClientType:           MistralVibe,
		Description:          "Mistral Vibe IDE",
		SettingsFile:         "config.toml",
		MCPServersPathPrefix: "/mcp_servers",
		RelPath:              []string{".vibe"},
		Extension:            TOML,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          "streamable-http",
			types.TransportTypeSSE:            httpTransportLabel,
			types.TransportTypeStreamableHTTP: "streamable-http",
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		// TOML configuration: uses array-of-tables format [[mcp_servers]]
		TOMLStorageType:   TOMLStorageTypeArray,
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".vibe", skillsDirName},
		SkillsProjectPath: []string{".vibe", skillsDirName},
	},
	{
		ClientType:           Codex,
		Description:          "OpenAI Codex CLI",
		SettingsFile:         "config.toml",
		MCPServersPathPrefix: "/mcp_servers",
		RelPath:              []string{".codex"},
		Extension:            TOML,
		// Codex doesn't support a transport type field - it auto-detects
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		// TOML configuration: uses nested tables format [mcp_servers.servername]
		TOMLStorageType:   TOMLStorageTypeMap,
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".agents", skillsDirName},
		SkillsProjectPath: []string{".agents", skillsDirName},
		SupportsPlugins:   true,
		// Codex discovers marketplaces at ~/.agents/plugins/marketplace.json
		// (personal) and $REPO_ROOT/.agents/plugins/marketplace.json (project).
		// ToolHive lays each plugin's source under that marketplace root,
		// namespaced by the "toolhive" marketplace name, so the manifest can
		// reference it with a relative "./toolhive/<name>" source.
		PluginsGlobalPath:  []string{".agents", "plugins", "toolhive"},
		PluginsProjectPath: []string{".agents", "plugins", "toolhive"},
		// LLM gateway: patches the same config.toml its MCP config uses, via a
		// dedicated TOML writer (llm_gateway_codex.go) rather than LLMGatewayKeys.
		LLMGatewayMode:     llmgateway.ModeCodexAuth,
		LLMBinaryName:      "codex",
		LLMSettingsFile:    "config.toml",
		LLMSettingsRelPath: []string{".codex"},
	},
	{
		ClientType:           KimiCli,
		Description:          "Kimi Code CLI",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".kimi"},
		Extension:            JSON,
		// Kimi CLI does not use a transport type field in the config file
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".kimi", skillsDirName},
		SkillsProjectPath: []string{".kimi", skillsDirName},
	},
	{
		ClientType:           Factory,
		Description:          "Factory.ai Droid CLI",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".factory"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".factory", skillsDirName},
		SkillsProjectPath: []string{".factory", skillsDirName},
	},
	{
		ClientType:           CopilotCli,
		Description:          "GitHub Copilot CLI",
		SettingsFile:         "mcp-config.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".copilot"},
		Extension:            JSON,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
	},
	{
		ClientType:           Qoder,
		Description:          "Qoder IDE",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{},
		PlatformPrefix: map[Platform][]string{
			PlatformDarwin:  {".qoder"},
			PlatformLinux:   {".qoder"},
			PlatformWindows: {"AppData", "Roaming", "Qoder", "SharedClientCache"},
		},
		Extension:                     JSON,
		IsTransportTypeFieldSupported: true,
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeSSE:            "sse",
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		SupportsSkills:    true,
		SkillsGlobalPath:  []string{".qoder", skillsDirName},
		SkillsProjectPath: []string{".qoder", skillsDirName},
	},
	{
		ClientType:           Pi,
		Description:          "Pi coding agent",
		SettingsFile:         "mcp.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".pi", "agent"},
		Extension:            JSON,
		// Pi rejects the legacy "sse" type, so SSE is intentionally unmapped
		// and no type field is written for SSE servers.
		SupportedTransportTypesMap: map[types.TransportType]string{
			types.TransportTypeStdio:          httpTransportLabel,
			types.TransportTypeStreamableHTTP: httpTransportLabel,
		},
		IsTransportTypeFieldSupported: true,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		ConfigDirEnvVar:    "PI_CODING_AGENT_DIR",
		SupportsSkills:     true,
		SkillsGlobalPath:   []string{".pi", "agent", skillsDirName},
		SkillsProjectPath:  []string{".pi", skillsDirName},
		LLMGatewayMode:     llmgateway.ModePi,
		LLMBinaryName:      "pi",
		LLMSettingsFile:    "models.json",
		LLMSettingsRelPath: []string{".pi", "agent"},
	},
	{
		ClientType:           T3Code,
		Description:          "T3 Code",
		SettingsFile:         "settings.json",
		MCPServersPathPrefix: "/mcpServers",
		RelPath:              []string{".t3", "userdata"},
		Extension:            JSON,
		// T3 Code's settings loader (readMcpServerSnippets) normalizes flat
		// {"url": "..."} shorthand entries (as documented in docs/user/tools.md)
		// into its internal {enabled: true, transport: {type: "http", url, headers: []}}
		// schema. Like Antigravity, T3 Code only supports Streamable HTTP for
		// remote URL servers; legacy SSE URLs may not load tools depending on
		// the underlying agent.
		IsTransportTypeFieldSupported: false,
		MCPServersUrlLabelMap: map[types.TransportType]string{
			types.TransportTypeStdio:          defaultURLFieldName,
			types.TransportTypeSSE:            defaultURLFieldName,
			types.TransportTypeStreamableHTTP: defaultURLFieldName,
		},
		ConfigDirEnvVar:        "T3CODE_HOME",
		ConfigDirEnvVarSubPath: []string{"userdata"},
		ValidateServerName:     validateT3CodeServerName,
	},
	{
		// Xcode does not support MCP; it is an LLM-gateway-only entry.
		// Cast LLMClientApp → ClientApp for internal config storage; the type
		// distinction matters only for swag enum generation (see LLMClientApp).
		ClientType:     ClientApp(Xcode),
		Description:    "GitHub Copilot for Xcode",
		LLMGatewayOnly: true,
		LLMGatewayMode: llmgateway.ModeProxy,
		// Full path is macOS-specific; on Linux/Windows this directory will not
		// exist, so DetectedLLMGatewayClients() naturally returns false there.
		LLMSettingsFile:    "editorSettings.json",
		LLMSettingsRelPath: []string{"Library", "Application Support", "GitHub Copilot for Xcode"},
		LLMGatewayKeys: []LLMGatewayKeySpec{
			{JSONPointer: "/openAIBaseURL", ValueField: "ProxyBaseURL"},
			{JSONPointer: "/apiKey", ValueField: "PlaceholderAPIKey"},
		},
	},
	{
		// Claude Desktop routes LLM traffic through the gateway via its
		// "third-party inference" surface. Unlike Claude Code (a single JSON
		// settings file), Desktop uses a configLibrary directory: one config
		// document per saved config plus a _meta.json selector naming the active
		// one. That document model does not fit JSON-key patching, so this entry
		// uses LLMGatewayMode "credential-helper" and carries no LLMGatewayKeys —
		// the dedicated credential-helper writer handles it. LLM-gateway-only for
		// workload registration; remote MCP servers are added to the same document
		// by "thv client connector" instead. Cast LLMClientApp → ClientApp for
		// internal storage.
		ClientType:     ClientApp(ClaudeDesktop),
		Description:    "Claude Desktop",
		LLMGatewayOnly: true,
		LLMGatewayMode: llmgateway.ModeCredentialHelper,
		// Settings file is the _meta.json selector; the writer derives the
		// containing configLibrary directory from it.
		LLMSettingsFile:    "_meta.json",
		LLMSettingsRelPath: []string{"Claude-3p", "configLibrary"},
		LLMSettingsPlatformPrefix: map[Platform][]string{
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Local"},
			PlatformLinux:   {".config"},
		},
		// Detect via the app's user-data directory, which exists once Claude
		// Desktop has run — the configLibrary directory above does not exist
		// until first configured, so it cannot be the detection signal.
		LLMDetectRelPath: []string{"Claude"},
		LLMDetectPlatformPrefix: map[Platform][]string{
			PlatformDarwin:  {"Library", "Application Support"},
			PlatformWindows: {"AppData", "Roaming"},
			PlatformLinux:   {".config"},
		},
		LLMManagedProfileDomain:   "com.anthropic.claudefordesktop.plist",
		LLMManagedSettingsRelPath: []string{"claude-desktop", "managed-settings.json"},
	},
}

// GetAllClients returns a slice of all supported MCP client types, sorted alphabetically.
// This is the single source of truth for valid client types.
func GetAllClients() []ClientApp {
	clients := make([]ClientApp, 0, len(supportedClientIntegrations))
	for _, config := range supportedClientIntegrations {
		if !config.LLMGatewayOnly {
			clients = append(clients, config.ClientType)
		}
	}
	// Sort alphabetically
	sort.Slice(clients, func(i, j int) bool {
		return clients[i] < clients[j]
	})
	return clients
}

// IsValidClient checks if the provided client type is supported.
func IsValidClient(clientType string) bool {
	for _, config := range supportedClientIntegrations {
		if string(config.ClientType) == clientType && !config.LLMGatewayOnly {
			return true
		}
	}
	return false
}

// GetClientDeprecation returns the deprecation warning message for a client type
// and whether the client is deprecated. The message is empty when the client is
// not deprecated.
func GetClientDeprecation(clientType ClientApp) (string, bool) {
	for _, config := range supportedClientIntegrations {
		if config.ClientType == clientType {
			return config.DeprecationMessage, config.Deprecated
		}
	}
	return "", false
}

// GetClientListFormatted returns a formatted multi-line string listing all supported clients
// with their descriptions, sorted alphabetically. This is suitable for use in CLI help text.
func GetClientListFormatted() string {
	// Create a sorted copy of MCP-capable configurations (exclude LLM-gateway-only entries).
	var configs []clientAppConfig
	for _, cfg := range supportedClientIntegrations {
		if !cfg.LLMGatewayOnly {
			configs = append(configs, cfg)
		}
	}
	sort.Slice(configs, func(i, j int) bool {
		return configs[i].ClientType < configs[j].ClientType
	})

	var sb strings.Builder
	for _, config := range configs {
		description := config.Description
		if config.Deprecated {
			description += " (deprecated)"
		}
		fmt.Fprintf(&sb, "  - %s: %s\n", config.ClientType, description)
	}
	return strings.TrimSuffix(sb.String(), "\n")
}

// GetClientListCSV returns a comma-separated list of all supported client types, sorted alphabetically.
// This is suitable for use in error messages.
func GetClientListCSV() string {
	clients := GetAllClients() // GetAllClients already returns sorted list
	clientStrs := make([]string, len(clients))
	for i, client := range clients {
		clientStrs[i] = string(client)
	}
	return strings.Join(clientStrs, ", ")
}

// ConfigFile represents a client configuration file
type ConfigFile struct {
	Path          string
	ClientType    ClientApp
	ConfigUpdater ConfigUpdater
	Extension     Extension
}

// FindClientConfig returns the client configuration file for a given client type.
func FindClientConfig(clientType ClientApp) (*ConfigFile, error) {
	manager, err := NewClientManager()
	if err != nil {
		return nil, err
	}
	return manager.FindClientConfig(clientType)
}

// FindClientConfig returns the client configuration file for a given client type using this manager's dependencies.
func (cm *ClientManager) FindClientConfig(clientType ClientApp) (*ConfigFile, error) {
	// retrieve the metadata of the config files
	configFile, err := cm.retrieveConfigFileMetadata(clientType)
	if err != nil {
		if errors.Is(err, ErrConfigFileNotFound) {
			// Propagate the error if the file is not found
			return nil, fmt.Errorf("%w for client %s", ErrConfigFileNotFound, clientType)
		}
		return nil, err
	}

	// validate the format of the config files
	err = validateConfigFileFormat(configFile)
	if err != nil {
		return nil, fmt.Errorf("failed to validate config file format: %w", err)
	}
	return configFile, nil
}

// FindRegisteredClientConfigs finds all registered client configs using this manager's dependencies
func (cm *ClientManager) FindRegisteredClientConfigs(ctx context.Context) ([]ConfigFile, error) {
	clientStatuses, err := cm.GetClientStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get client status: %w", err)
	}

	var configFiles []ConfigFile
	for _, clientStatus := range clientStatuses {
		if !clientStatus.Installed || !clientStatus.Registered {
			continue
		}
		cf, err := cm.FindClientConfig(clientStatus.ClientType)
		if err != nil {
			if errors.Is(err, ErrConfigFileNotFound) {
				slog.Debug("client config file not found, creating", "client", clientStatus.ClientType)
				cf, err = cm.CreateClientConfig(clientStatus.ClientType)
				if err != nil {
					slog.Warn("unable to create client config", "client", clientStatus.ClientType, "error", err)
					continue
				}
				slog.Debug("successfully created client config file", "client", clientStatus.ClientType)
			} else {
				slog.Warn("unable to process client config", "client", clientStatus.ClientType, "error", err)
				continue
			}
		}
		configFiles = append(configFiles, *cf)
	}

	return configFiles, nil
}

// CreateClientConfig creates a new client configuration file for a given client type.
func CreateClientConfig(clientType ClientApp) (*ConfigFile, error) {
	manager, err := NewClientManager()
	if err != nil {
		return nil, err
	}
	return manager.CreateClientConfig(clientType)
}

// CreateClientConfig creates a new client configuration file for a given client type using this manager's dependencies.
func (cm *ClientManager) CreateClientConfig(clientType ClientApp) (*ConfigFile, error) {
	// Find the configuration for the requested client type
	clientCfg := cm.lookupClientAppConfig(clientType)
	if clientCfg == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedClientType, clientType)
	}
	if clientCfg.LLMGatewayOnly {
		return nil, fmt.Errorf("%w: %s does not support MCP configuration", ErrUnsupportedClientType, clientType)
	}

	// Build the path to the configuration file
	path := cm.buildMCPConfigPath(clientCfg)

	// Validate that the file does not already exist
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		return nil, fmt.Errorf("client config file already exists at %s", path)
	}

	// Create the file if it does not exist
	slog.Debug("creating new client config file", "path", path)

	// Create parent directories if they don't exist
	parentDir := filepath.Dir(path)
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create parent directories for %s: %w", path, err)
	}

	var initialContent []byte
	switch clientCfg.Extension {
	case YAML, TOML:
		// For YAML and TOML files, create an empty file - the updater will initialize structure as needed
		initialContent = []byte("")
	case JSON:
		// JSON files get empty object
		initialContent = []byte("{}")
	}

	err := os.WriteFile(path, initialContent, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create client config file: %w", err)
	}

	return cm.FindClientConfig(clientType)
}

// Upsert updates/inserts an MCP server in a client configuration file
// It is a wrapper around the ConfigUpdater.Upsert method. Because the
// ConfigUpdater is different for each client type, we need to handle
// the different types of McpServer objects. For example, VSCode and ClaudeCode allows
// for a `type` field, but Cursor and others do not. This allows us to
// build up more complex MCP server configurations for different clients
// without leaking them into the CMD layer.
func Upsert(cf ConfigFile, name string, url string, transportType string) error {
	manager, err := NewClientManager()
	if err != nil {
		return err
	}
	return manager.Upsert(cf, name, url, transportType)
}

// Upsert updates/inserts an MCP server in a client configuration file using this manager's dependencies.
func (cm *ClientManager) Upsert(cf ConfigFile, name string, url string, transportType string) error {
	cfg := cm.lookupClientAppConfig(cf.ClientType)
	if cfg == nil {
		return nil
	}
	if cfg.ValidateServerName != nil {
		if err := cfg.ValidateServerName(name); err != nil {
			return err
		}
	}
	server := buildMCPServer(url, transportType, cfg)
	return cf.ConfigUpdater.Upsert(name, server)
}

// buildMCPServer constructs an MCPServer struct with the appropriate URL field and optional type field.
// The URL field name is determined by looking up the transport type in MCPServersUrlLabelMap.
// If the map is nil or the transport type is not found, it falls back to "url" as the default.
// For most clients, all transport types map to the same URL field (e.g., "url"), but some clients
// like Gemini CLI use different URL fields per transport type (e.g., "url" for SSE, "httpUrl" for streamable HTTP).
func buildMCPServer(url, transportType string, clientCfg *clientAppConfig) MCPServer {
	server := MCPServer{}

	// Determine the URL field name from the transport type using MCPServersUrlLabelMap
	urlFieldName := defaultURLFieldName // default fallback
	if clientCfg.MCPServersUrlLabelMap != nil {
		if mappedUrlField, ok := clientCfg.MCPServersUrlLabelMap[types.TransportType(transportType)]; ok {
			urlFieldName = mappedUrlField
		}
	}

	// Set the URL in the appropriate field
	switch urlFieldName {
	case "serverUrl":
		server.ServerUrl = url
	case "httpUrl":
		server.HttpUrl = url
	case "uri":
		server.Uri = url
	default:
		server.Url = url
	}

	// Add transport type field if supported by the client
	if clientCfg.IsTransportTypeFieldSupported {
		if mappedType, ok := clientCfg.SupportedTransportTypesMap[types.TransportType(transportType)]; ok {
			server.Type = mappedType
		}
	}

	return server
}

// retrieveConfigFileMetadata retrieves the metadata for client configuration files using this manager's dependencies.
func (cm *ClientManager) retrieveConfigFileMetadata(clientType ClientApp) (*ConfigFile, error) {
	// Find the configuration for the requested client type
	clientCfg := cm.lookupClientAppConfig(clientType)
	if clientCfg == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedClientType, clientType)
	}

	// Build the path to the configuration file
	path := cm.buildMCPConfigPath(clientCfg)

	// Validate that the file exists
	if err := validateConfigFileExists(path); err != nil {
		return nil, err
	}

	// Create a config updater for this file based on the extension
	var configUpdater ConfigUpdater
	switch clientCfg.Extension {
	case YAML:
		// Use the generic YAML converter with configuration from clientAppConfig
		converter := NewGenericYAMLConverter(clientCfg)
		configUpdater = &YAMLConfigUpdater{
			Path:      path,
			Converter: converter,
		}
	case TOML:
		serversKey := extractServersKeyFromConfig(clientCfg)
		urlLabel := extractURLLabelFromConfig(clientCfg)

		// Choose TOML updater based on storage type
		if clientCfg.TOMLStorageType == TOMLStorageTypeMap {
			// Use map-based format [section.servername] (e.g., Codex)
			configUpdater = &TOMLMapConfigUpdater{
				Path:       path,
				ServersKey: serversKey,
				URLField:   urlLabel,
			}
		} else {
			// Default to array-of-tables format [[section]] (e.g., Mistral Vibe)
			configUpdater = &TOMLConfigUpdater{
				Path:            path,
				ServersKey:      serversKey,
				IdentifierField: "name", // TOML configs use "name" as the identifier
				URLField:        urlLabel,
			}
		}
	case JSON:
		configUpdater = &JSONConfigUpdater{
			Path:                 path,
			MCPServersPathPrefix: clientCfg.MCPServersPathPrefix,
		}
	}

	// Return the configuration file metadata
	return &ConfigFile{
		Path:          path,
		ConfigUpdater: configUpdater,
		ClientType:    clientCfg.ClientType,
		Extension:     clientCfg.Extension,
	}, nil
}

// buildMCPConfigPath resolves the absolute path to the client's MCP settings
// file, honoring cfg.ConfigDirEnvVar when it is set.
func (cm *ClientManager) buildMCPConfigPath(cfg *clientAppConfig) string {
	if dir := cm.configDirOverride(cfg); dir != "" {
		return filepath.Join(dir, cfg.SettingsFile)
	}
	return buildConfigFilePath(cfg.SettingsFile, cfg.RelPath, cfg.PlatformPrefix, []string{cm.homeDir})
}

// configDirOverride returns the absolute directory named by cfg.ConfigDirEnvVar,
// or "" when the client has no override variable or it is unset.
func (cm *ClientManager) configDirOverride(cfg *clientAppConfig) string {
	if cfg.ConfigDirEnvVar == "" {
		return ""
	}
	dir := os.Getenv(cfg.ConfigDirEnvVar)
	if dir == "" {
		return ""
	}
	dir = expandConfigDirTilde(dir, cm.homeDir, Platform(runtime.GOOS))
	if !filepath.IsAbs(dir) {
		if absolute, err := filepath.Abs(dir); err == nil {
			dir = absolute
		}
	}
	if len(cfg.ConfigDirEnvVarSubPath) > 0 {
		parts := make([]string, 0, 1+len(cfg.ConfigDirEnvVarSubPath))
		parts = append(parts, dir)
		parts = append(parts, cfg.ConfigDirEnvVarSubPath...)
		dir = filepath.Join(parts...)
	}
	return dir
}

// expandConfigDirTilde expands a leading "~" or "~/" against homeDir.
// Backslash-separated "~\" is only expanded on Windows so POSIX relative paths
// starting with "~\" are left untouched.
func expandConfigDirTilde(dir, homeDir string, goos Platform) string {
	switch {
	case dir == "~":
		return homeDir
	case strings.HasPrefix(dir, "~/"):
		return filepath.Join(homeDir, dir[2:])
	case goos == PlatformWindows && strings.HasPrefix(dir, `~\`):
		return filepath.Join(homeDir, dir[2:])
	default:
		return dir
	}
}

func buildConfigFilePath(settingsFile string, relPath []string, platformPrefix map[Platform][]string, path []string) string {
	if prefix, ok := platformPrefix[Platform(runtime.GOOS)]; ok {
		path = append(path, prefix...)
	}
	path = append(path, relPath...)
	path = append(path, settingsFile)
	return filepath.Clean(filepath.Join(path...))
}

// validateConfigFileExists validates that a client configuration file exists.
func validateConfigFileExists(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return ErrConfigFileNotFound
	}
	return nil
}

func validateConfigFileFormat(cf *ConfigFile) error {
	data, err := os.ReadFile(cf.Path)
	if err != nil {
		return fmt.Errorf("failed to read file %s: %w", cf.Path, err)
	}

	// For YAML and TOML files, empty content is valid
	// For JSON files, default to empty object if the file is empty
	if len(data) == 0 {
		switch cf.Extension {
		case YAML, TOML:
			return nil // Empty YAML/TOML files are valid
		case JSON:
			data = []byte("{}") // Default to an empty JSON object
		}
	}

	switch cf.Extension {
	case YAML:
		var temp any
		err = yaml.Unmarshal(data, &temp)
		if err != nil {
			return fmt.Errorf("failed to parse YAML for file %s: %w", cf.Path, err)
		}
	case TOML:
		var temp any
		err = toml.Unmarshal(data, &temp)
		if err != nil {
			return fmt.Errorf("failed to parse TOML for file %s: %w", cf.Path, err)
		}
	case JSON:
		_, err = hujson.Parse(data)
		if err != nil {
			return fmt.Errorf("failed to parse JSON for file %s: %w", cf.Path, err)
		}
	}
	return nil
}

const t3CodeMaxServerNameLen = 48

// validateServerNameForClient validates an MCP server name against the client's
// configured validator (if any) without requiring the client's config file to
// exist on disk first.
func validateServerNameForClient(clientType ClientApp, name string) error {
	for i := range supportedClientIntegrations {
		if supportedClientIntegrations[i].ClientType == clientType {
			if supportedClientIntegrations[i].ValidateServerName != nil {
				return supportedClientIntegrations[i].ValidateServerName(name)
			}
			return nil
		}
	}
	return nil
}

// validateT3CodeServerName enforces T3 Code's McpServerName schema
// (^[a-z][a-z0-9_-]*$, max 48 chars, excluding reserved built-in names).
// Writing an invalid key into settings.json causes T3 Code to fail decoding
// the entire settings file and fall back to defaults.
func validateT3CodeServerName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: server name must not be empty", ErrIncompatibleServerName)
	}
	if len(name) > t3CodeMaxServerNameLen {
		return fmt.Errorf(
			"%w: %q exceeds T3 Code's %d-character server name limit",
			ErrIncompatibleServerName, name, t3CodeMaxServerNameLen,
		)
	}
	if name == "t3-code" || name == "t3-code-direct" {
		return fmt.Errorf("%w: %q is reserved for T3 Code", ErrIncompatibleServerName, name)
	}
	if name[0] < 'a' || name[0] > 'z' {
		return fmt.Errorf(
			"%w: %q must start with a lowercase ASCII letter for T3 Code",
			ErrIncompatibleServerName, name,
		)
	}
	for _, r := range name[1:] {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		if !isLower && !isDigit && r != '-' && r != '_' {
			return fmt.Errorf(
				"%w: %q contains character %q not allowed by T3 Code (allowed: a-z, 0-9, -, _)",
				ErrIncompatibleServerName, name, r,
			)
		}
	}
	return nil
}
