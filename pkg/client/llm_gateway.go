// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/stacklok/toolhive/pkg/fileutils"
	"github.com/stacklok/toolhive/pkg/llmgateway"
)

// llmPlaceholderAPIKey is the static API key written into proxy-mode tool
// configurations. The localhost reverse proxy accepts any non-empty value.
const llmPlaceholderAPIKey = "thv-proxy"

// llmPatchOp is a single RFC 6902 JSON Patch operation, marshaled via
// encoding/json so all string fields are properly escaped.
type llmPatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value,omitempty"`
}

// ConfigureLLMGateway patches the tool's LLM-gateway settings file with cfg
// and returns the absolute path of the patched file.
//
// It uses fileutils.WithFileLock so concurrent calls (e.g. two "thv llm setup"
// invocations) are serialised. Comments and trailing commas in JSONC settings
// files are preserved via hujson. Writes are crash-safe via AtomicWriteFile.
func (cm *ClientManager) ConfigureLLMGateway(clientType ClientApp, cfg llmgateway.ApplyConfig) (string, error) {
	appCfg := cm.lookupClientAppConfig(clientType)
	if appCfg == nil || appCfg.LLMGatewayMode == "" {
		return "", fmt.Errorf("client %q does not support LLM gateway configuration", clientType)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModeLaunch {
		return "", launchModeNoFilesError(clientType)
	}

	// Credential-helper clients (Claude Desktop) use a document + selector model
	// that does not fit JSON-key patching; dispatch to the dedicated writer.
	if appCfg.LLMGatewayMode == llmgateway.ModeCredentialHelper {
		return cm.configureCredentialHelper(appCfg, cfg)
	}
	// Codex's config is TOML, not JSON, and authenticates via a command-backed
	// bearer token rather than JSON-Pointer keys; dispatch to its writer.
	if appCfg.LLMGatewayMode == llmgateway.ModeCodexAuth {
		return cm.configureCodexAuth(appCfg, cfg)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModePi {
		return cm.configurePi(appCfg, cfg)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModeVSCode {
		return cm.configureVSCode(appCfg, cfg)
	}

	path := cm.buildLLMSettingsPath(appCfg)

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("creating directory for %s: %w", path, err)
	}

	err := fileutils.WithFileLock(path, func() error {
		content, err := readOrInitFile(path, []byte("{}"))
		if err != nil {
			return err
		}

		// Parse with hujson first so that JSONC (comments, trailing commas) is
		// handled correctly for all subsequent operations.
		v, err := parseJSONC(content, path)
		if err != nil {
			return err
		}

		if err := applyLLMGatewayKeys(&v, appCfg.LLMGatewayKeys, cfg, path); err != nil {
			return err
		}

		formatted, err := hujson.Format(v.Pack())
		if err != nil {
			return fmt.Errorf("formatting %s: %w", path, err)
		}
		return fileutils.AtomicWriteFile(path, formatted, 0o600)
	})
	if err != nil {
		return "", err
	}
	return path, nil
}

// applyLLMGatewayKeys writes or removes each key spec into v according to cfg.
// Specs with ClearWhenEmpty=true are removed when their resolved value is empty,
// allowing conditional keys (e.g. NODE_TLS_REJECT_UNAUTHORIZED) to be cleaned
// up when the associated flag is cleared. The Bedrock keys of a setup without
// Bedrock compat are the exception: they are removed only when
// cfg.ClearBedrockKeys says the previous setup wrote them, and are otherwise
// left as the user set them.
func applyLLMGatewayKeys(v *hujson.Value, specs []LLMGatewayKeySpec, cfg llmgateway.ApplyConfig, filePath string) error {
	if !cfg.BedrockCompat && !cfg.ClearBedrockKeys {
		specs = withoutBedrockKeys(specs)
	}

	// Resolve all values up front so an unknown ValueField fails fast before
	// any file is modified.
	values, err := resolveLLMKeyValues(specs, cfg)
	if err != nil {
		return err
	}

	// Ensure ancestors only for specs that will be written (not removed).
	for i, spec := range specs {
		if spec.ClearWhenEmpty && values[i] == "" {
			continue
		}
		if err := ensureLLMAncestors(v, spec.JSONPointer, filePath); err != nil {
			return err
		}
	}

	// Standardize once for existence checks in the remove path.
	standardized, err := standardizeJSONC(v, filePath)
	if err != nil {
		return err
	}

	for i, spec := range specs {
		value := values[i]
		if spec.ClearWhenEmpty && value == "" {
			if err := removeLLMKey(v, spec.JSONPointer, filePath, standardized); err != nil {
				return err
			}
			continue
		}
		if err := addLLMKey(v, spec.JSONPointer, value, filePath); err != nil {
			return err
		}
	}
	return nil
}

// resolveLLMKeyValues returns the value each spec writes, in spec order: its
// Literal when set, otherwise the cfg field named by its ValueField.
func resolveLLMKeyValues(specs []LLMGatewayKeySpec, cfg llmgateway.ApplyConfig) ([]string, error) {
	values := make([]string, len(specs))
	for i, spec := range specs {
		if spec.Literal != "" {
			values[i] = spec.Literal
			continue
		}
		v, err := llmValueForSpec(spec.ValueField, cfg)
		if err != nil {
			return nil, err
		}
		values[i] = v
	}
	return values, nil
}

// removeLLMKey removes the key at ptr from v if it exists. standardized is
// pre-computed hujson.Standardize output used for the existence check.
func removeLLMKey(v *hujson.Value, ptr, filePath string, standardized []byte) error {
	if !jsonPointerExists(standardized, ptr) {
		return nil
	}
	patchDoc, err := json.Marshal([]llmPatchOp{{Op: "remove", Path: ptr}})
	if err != nil {
		return fmt.Errorf("marshaling remove patch for %s: %w", ptr, err)
	}
	if err := v.Patch(patchDoc); err != nil {
		return fmt.Errorf("removing %s from %s: %w", ptr, filePath, err)
	}
	return nil
}

// addLLMKey writes value to the key at ptr inside v.
func addLLMKey(v *hujson.Value, ptr, value, filePath string) error {
	valueJSON, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshaling value for %s: %w", ptr, err)
	}
	patchDoc, err := json.Marshal([]llmPatchOp{{Op: "add", Path: ptr, Value: valueJSON}})
	if err != nil {
		return fmt.Errorf("marshaling patch for %s: %w", ptr, err)
	}
	if err := v.Patch(patchDoc); err != nil {
		return fmt.Errorf("patching %s in %s: %w", ptr, filePath, err)
	}
	return nil
}

// RevertLLMGateway removes the LLM gateway keys from the tool's settings file.
// The Bedrock keys of Claude Code and Codex are removed only when
// clearBedrockKeys is set, i.e. when the setup being reverted wrote them;
// otherwise they are the user's own and are left alone. Other clients have no
// Bedrock keys and ignore it. If the file does not exist the call is a no-op.
// Comments and trailing commas in JSONC settings files are preserved.
func (cm *ClientManager) RevertLLMGateway(clientType ClientApp, configPath string, clearBedrockKeys bool) error {
	appCfg := cm.lookupClientAppConfig(clientType)
	if appCfg == nil || appCfg.LLMGatewayMode == "" {
		return fmt.Errorf("client %q does not support LLM gateway configuration", clientType)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModeLaunch {
		return launchModeNoFilesError(clientType)
	}

	// Credential-helper clients (Claude Desktop) revert via the dedicated writer.
	if appCfg.LLMGatewayMode == llmgateway.ModeCredentialHelper {
		return cm.revertCredentialHelper(appCfg, configPath)
	}
	// Codex reverts via its dedicated TOML writer.
	if appCfg.LLMGatewayMode == llmgateway.ModeCodexAuth {
		return cm.revertCodexAuth(appCfg, configPath, clearBedrockKeys)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModePi {
		return cm.revertPi(appCfg, configPath)
	}
	if appCfg.LLMGatewayMode == llmgateway.ModeVSCode {
		return cm.revertVSCode(appCfg, configPath)
	}

	specs := appCfg.LLMGatewayKeys
	if !clearBedrockKeys {
		specs = withoutBedrockKeys(specs)
	}
	return revertJSONPointerGateway(specs, configPath)
}

// withoutBedrockKeys returns specs minus the Bedrock-compat keys, for a setup
// or revert that must leave them as the user set them.
func withoutBedrockKeys(specs []LLMGatewayKeySpec) []LLMGatewayKeySpec {
	return slices.DeleteFunc(slices.Clone(specs), func(spec LLMGatewayKeySpec) bool {
		return isBedrockValueField(spec.ValueField)
	})
}

// revertJSONPointerGateway removes the keys in specs from configPath, the
// JSON-Pointer-based revert path shared by every LLM-gateway mode except
// ModeCredentialHelper and ModeCodexAuth (which use dedicated writers).
func revertJSONPointerGateway(specs []LLMGatewayKeySpec, configPath string) error {
	// Guard against a missing file (or deleted parent directory) before trying
	// to acquire the lock — WithFileLock creates configPath+".lock", which
	// fails when the directory no longer exists.
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil
	}

	return fileutils.WithFileLock(configPath, func() error {
		content, err := os.ReadFile(configPath) // #nosec G304 -- path is caller-supplied config file
		if err != nil {
			if os.IsNotExist(err) {
				return nil // file removed between stat and lock acquisition
			}
			return fmt.Errorf("reading %s: %w", configPath, err)
		}
		if len(content) == 0 {
			return nil
		}

		v, err := parseJSONC(content, configPath)
		if err != nil {
			return err
		}

		// Standardize once for all existence checks below.
		standardized, err := standardizeJSONC(&v, configPath)
		if err != nil {
			return err
		}

		for _, spec := range specs {
			// Skip keys that are already absent — avoids brittle error-string matching.
			if !jsonPointerExists(standardized, spec.JSONPointer) {
				continue
			}
			patchDoc, err := json.Marshal([]llmPatchOp{{Op: "remove", Path: spec.JSONPointer}})
			if err != nil {
				return fmt.Errorf("marshaling patch for %s: %w", spec.JSONPointer, err)
			}
			if err := v.Patch(patchDoc); err != nil {
				return fmt.Errorf("reverting %s from %s: %w", spec.JSONPointer, configPath, err)
			}
		}

		formatted, err := hujson.Format(v.Pack())
		if err != nil {
			return fmt.Errorf("formatting %s: %w", configPath, err)
		}
		return fileutils.AtomicWriteFile(configPath, formatted, 0o600)
	})
}

// IsLLMGatewaySupported reports whether clientType has LLM gateway support.
func (cm *ClientManager) IsLLMGatewaySupported(clientType ClientApp) bool {
	cfg := cm.lookupClientAppConfig(clientType)
	return cfg != nil && cfg.LLMGatewayMode != ""
}

var promptCacheEnvironmentControls = [...]string{
	"FORCE_PROMPT_CACHING_5M",
	"CLAUDE_CODE_PROMPT_CACHE_TTL",
	"CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL",
}

// PromptCacheConflict reports a locally discoverable setting that may override
// ToolHive's one-hour Claude Code prompt-cache configuration.
func (*ClientManager) PromptCacheConflict(clientType ClientApp) (string, error) {
	if clientType != ClaudeCode {
		return "", nil
	}
	return promptCacheConflict(claudeCodeManagedSettingsDir(runtime.GOOS), os.LookupEnv)
}

type promptCacheControl struct {
	value  string
	source string
}

func promptCacheConflict(
	managedDir string, lookupEnv func(string) (string, bool),
) (string, error) {
	controls := make(map[string]promptCacheControl, 5)
	settingsPaths, err := managedPromptCacheSettingsPaths(managedDir)
	if err != nil {
		return "", err
	}
	for _, path := range settingsPaths {
		if err := mergePromptCacheControls(path, controls); err != nil {
			return "", err
		}
	}
	for _, name := range promptCacheEnvironmentControls {
		if value, ok := lookupEnv(name); ok {
			controls[name] = promptCacheControl{strings.TrimSpace(value), "the process environment"}
		}
	}
	return promptCacheConflictDescription(controls), nil
}

func managedPromptCacheSettingsPaths(managedDir string) ([]string, error) {
	if managedDir == "" {
		return nil, nil
	}
	paths := []string{filepath.Join(managedDir, "managed-settings.json")}
	dropInDir := filepath.Join(managedDir, "managed-settings.d")
	dropIns, err := os.ReadDir(dropInDir)
	if err != nil {
		if os.IsNotExist(err) {
			return paths, nil
		}
		return nil, fmt.Errorf("reading Claude Code managed settings drop-in directory: %w", err)
	}
	for _, entry := range dropIns {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		paths = append(paths, filepath.Join(dropInDir, entry.Name()))
	}
	return paths, nil
}

func mergePromptCacheControls(path string, controls map[string]promptCacheControl) error {
	content, err := os.ReadFile(path) // #nosec G304 -- paths are registered client settings locations
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if len(content) == 0 {
		return nil
	}

	v, err := parseJSONC(content, path)
	if err != nil {
		return err
	}
	standardized, err := standardizeJSONC(&v, path)
	if err != nil {
		return err
	}
	var settings map[string]any
	if err := json.Unmarshal(standardized, &settings); err != nil {
		return fmt.Errorf("decoding %s: %w", path, err)
	}
	env, _ := settings["env"].(map[string]any)
	for _, name := range promptCacheEnvironmentControls {
		value, ok := env[name].(string)
		if !ok {
			continue
		}
		controls[name] = promptCacheControl{strings.TrimSpace(value), path}
	}
	for _, name := range []string{"promptCacheTtl", "subagentPromptCacheTtl"} {
		if value, ok := settings[name].(string); ok {
			controls[name] = promptCacheControl{strings.TrimSpace(value), path}
		}
	}
	return nil
}

func promptCacheConflictDescription(controls map[string]promptCacheControl) string {
	if force, ok := controls["FORCE_PROMPT_CACHING_5M"]; ok && force.value == "1" {
		return formatPromptCacheConflict("FORCE_PROMPT_CACHING_5M", force)
	}

	buckets := []struct {
		environmentVariable string
		setting             string
	}{
		{environmentVariable: "CLAUDE_CODE_PROMPT_CACHE_TTL", setting: "promptCacheTtl"},
		{environmentVariable: "CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL", setting: "subagentPromptCacheTtl"},
	}
	for _, bucket := range buckets {
		if envValue, ok := controls[bucket.environmentVariable]; ok {
			switch strings.ToLower(envValue.value) {
			case "5m":
				return formatPromptCacheConflict(bucket.environmentVariable, envValue)
			case "1h":
				continue
			}
		}
		if setting, ok := controls[bucket.setting]; ok && strings.EqualFold(setting.value, "5m") {
			return formatPromptCacheConflict(bucket.setting, setting)
		}
	}
	return ""
}

func formatPromptCacheConflict(name string, control promptCacheControl) string {
	return fmt.Sprintf("%s=%s in %s", name, control.value, control.source)
}

func parseJSONC(content []byte, path string) (hujson.Value, error) {
	v, err := hujson.Parse(content)
	if err != nil {
		return hujson.Value{}, fmt.Errorf("parsing %s: %w", path, err)
	}
	return v, nil
}

func standardizeJSONC(v *hujson.Value, path string) ([]byte, error) {
	standardized, err := hujson.Standardize(v.Pack())
	if err != nil {
		return nil, fmt.Errorf("standardizing %s: %w", path, err)
	}
	return standardized, nil
}

func claudeCodeManagedSettingsDir(goos string) string {
	switch goos {
	case "darwin":
		return filepath.Join(string(filepath.Separator), "Library", "Application Support", "ClaudeCode")
	case "linux":
		return filepath.Join(string(filepath.Separator), "etc", "claude-code")
	case "windows":
		programFiles := os.Getenv("ProgramFiles")
		if programFiles == "" {
			programFiles = `C:\Program Files`
		}
		return filepath.Join(programFiles, "ClaudeCode")
	default:
		return ""
	}
}

// IsManaged reports whether a managed configuration source (an MDM profile on
// macOS, a managed settings file on Linux) is present for the given client.
// When true, the client reads config from the managed source and ignores the
// local config "thv llm setup" writes, so setup warns the user.
func (cm *ClientManager) IsManaged(clientType ClientApp) bool {
	cfg := cm.lookupClientAppConfig(clientType)
	return cfg != nil && managedProfilePresent(cfg)
}

// LLMGatewayModeFor returns the client's configured gateway integration mode,
// or "" when the client is unknown or does not support an LLM gateway.
func (cm *ClientManager) LLMGatewayModeFor(clientType ClientApp) string {
	cfg := cm.lookupClientAppConfig(clientType)
	if cfg == nil {
		return ""
	}
	return cfg.LLMGatewayMode
}

// DetectedLLMGatewayClients returns the subset of LLM-gateway-capable clients
// that are installed on this machine. Most clients require their settings
// directory and, when configured, their binary on $PATH. A client with an
// LLMInstalledDetector hook (e.g. Codex's desktop app) is also detected when
// the hook returns true; CLI and desktop evidence still produce one canonical
// result.
//
// Requiring both CLI signals prevents false positives from leftover config
// directories (e.g. ~/.claude or ~/.gemini) after a tool is uninstalled.
// GUI editors leave LLMBinaryName empty so detection matches the settings-dir
// check used by IsClientInstalled; those apps are often absent from $PATH.
func (cm *ClientManager) DetectedLLMGatewayClients() []ClientApp {
	var result []ClientApp
	for i := range cm.clientIntegrations {
		cfg := &cm.clientIntegrations[i]
		if cfg.LLMGatewayMode == "" {
			continue
		}
		if cm.isClientInstalled(cfg) {
			result = append(result, cfg.ClientType)
		}
	}
	return result
}

// isClientInstalled reports whether a single LLM-gateway-capable client appears
// to be installed. The shared check (settings/detection directory exists and,
// when configured, the binary is on $PATH) is augmented by an optional
// per-client LLMInstalledDetector hook (e.g. Codex desktop app detection).
func (cm *ClientManager) isClientInstalled(cfg *clientAppConfig) bool {
	if cm.sharedCLIDetection(cfg) {
		return true
	}
	if cfg.LLMInstalledDetector == nil {
		return false
	}
	installed, err := cfg.LLMInstalledDetector()
	if err != nil {
		// Log the detector failure so it's distinguishable from "not installed"
		// rather than silently treating a detection error as absence.
		slog.Warn("LLM client detection hook failed",
			"client", cfg.ClientType, "error", err)
		return false
	}
	return installed
}

func (cm *ClientManager) llmDetectDir(cfg *clientAppConfig) string {
	if cfg.LLMDetectRelPath != nil {
		return buildConfigFilePath("", cfg.LLMDetectRelPath, cfg.LLMDetectPlatformPrefix, []string{cm.homeDir})
	}
	return filepath.Dir(cm.buildLLMSettingsPath(cfg))
}

// sharedCLIDetection implements the generic CLI detection shared by all
// LLM-gateway-capable clients: the detection directory (or settings directory)
// must exist, and when LLMBinaryName is set the binary must be found on $PATH.
func (cm *ClientManager) sharedCLIDetection(cfg *clientAppConfig) bool {
	// Detection directory: for GUI apps whose settings directory does not
	// exist until first configured (e.g. Claude Desktop's configLibrary),
	// LLMDetectRelPath points at a directory that exists once the app is
	// installed. Otherwise fall back to the settings directory.
	if _, err := os.Stat(cm.llmDetectDir(cfg)); err != nil {
		return false
	}
	if cfg.LLMBinaryName != "" {
		if cm.lookPath == nil {
			return false
		}
		if _, err := cm.lookPath(cfg.LLMBinaryName); err != nil {
			return false
		}
	}
	return true
}

// LLMClientDetectionHint explains why clientType was not detected. Empty when
// there is nothing extra to say (unknown client, already installed, or the
// settings directory itself is missing).
func (cm *ClientManager) LLMClientDetectionHint(clientType ClientApp) string {
	cfg := cm.lookupClientAppConfig(clientType)
	if cfg == nil || cfg.LLMGatewayMode == "" || cfg.LLMBinaryName == "" {
		return ""
	}
	if cm.isClientInstalled(cfg) {
		return ""
	}
	if _, err := os.Stat(cm.llmDetectDir(cfg)); err != nil {
		return ""
	}
	return fmt.Sprintf("settings directory exists but %q was not found on PATH", cfg.LLMBinaryName)
}

// buildLLMSettingsPath resolves the absolute path to the LLM settings file
// for the given client using the same PlatformPrefix logic as MCP config paths,
// honoring cfg.ConfigDirEnvVar when it is set.
func (cm *ClientManager) buildLLMSettingsPath(cfg *clientAppConfig) string {
	if dir := cm.configDirOverride(cfg); dir != "" {
		return filepath.Join(dir, cfg.LLMSettingsFile)
	}
	return buildConfigFilePath(
		cfg.LLMSettingsFile,
		cfg.LLMSettingsRelPath,
		cfg.LLMSettingsPlatformPrefix,
		[]string{cm.homeDir},
	)
}

// resolveApplyConfigField maps a ValueField name to its runtime value from cfg.
// Returns (value, true) for any recognized field, ("", false) for unknown ones.
// This is the single source of truth for ValueField semantics shared by both
// LLMGatewayKeySpec (settings-file patching) and LLMEnvFileKeySpec (.env injection).
func resolveApplyConfigField(valueField string, cfg llmgateway.ApplyConfig) (string, bool) {
	switch valueField {
	case "GatewayURL":
		return cfg.GatewayURL, true
	case "AnthropicBaseURL":
		// Use the pre-computed Anthropic base URL when available; fall back to
		// GatewayURL so existing configs continue to work without the prefix.
		if cfg.AnthropicBaseURL != "" {
			return cfg.AnthropicBaseURL, true
		}
		return cfg.GatewayURL, true
	case "ProxyBaseURL":
		return cfg.ProxyBaseURL, true
	case "ProxyOrigin":
		return llmgateway.ProxyOriginOf(cfg.ProxyBaseURL), true
	case "TokenHelperCommand":
		return cfg.TokenHelperCommand, true
	case "PlaceholderAPIKey":
		return llmPlaceholderAPIKey, true
	case "ClaudeCodeHelperTTLMillis":
		// Constant, independent of cfg: how often Claude Code re-invokes the
		// apiKeyHelper. Kept in sync with the token source's preemptive refresh
		// window (see pkg/llmgateway constants).
		return strconv.FormatInt(llmgateway.ClaudeCodeHelperTTL.Milliseconds(), 10), true
	case "NodeTLSRejectUnauthorized":
		if cfg.TLSSkipVerify {
			return "0", true
		}
		return "", true
	case "PromptCacheTTL":
		if !cfg.ShortPromptCache {
			return "1h", true
		}
		return "", true
	case "PromptCache1HLegacy":
		if !cfg.ShortPromptCache {
			return "1", true
		}
		return "", true
	default:
		return resolveBedrockField(valueField, cfg)
	}
}

// resolveBedrockField resolves the Claude Code bedrock-compat ValueFields. The
// values are written only in bedrock-compat mode; otherwise they resolve to ""
// so their ClearWhenEmpty key specs remove the key. Returns (_, false) for any
// non-bedrock field so the caller can report an unknown ValueField.
func resolveBedrockField(valueField string, cfg llmgateway.ApplyConfig) (string, bool) {
	var v string
	switch valueField {
	case "BedrockDisableExperimentalBetas":
		v = "1"
	case "BedrockHaikuModel":
		v = cfg.BedrockHaikuModel
	case "BedrockOpusModel":
		v = cfg.BedrockOpusModel
	case "BedrockSonnetModel":
		v = cfg.BedrockSonnetModel
	case "BedrockFableModel":
		v = cfg.BedrockFableModel
	default:
		return "", false
	}
	if !cfg.BedrockCompat {
		return "", true
	}
	return v, true
}

// isBedrockValueField reports whether valueField names a Bedrock-compat value,
// the keys ToolHive owns only while a Bedrock setup has written them.
func isBedrockValueField(valueField string) bool {
	_, ok := resolveBedrockField(valueField, llmgateway.ApplyConfig{})
	return ok
}

// llmValueForSpec returns the config value for a settings-file key spec.
// An unrecognised ValueField is a programming error and returns an error so
// typos are caught at call time rather than silently written into user config.
// Use LLMGatewayKeySpec.Literal for constant values.
func llmValueForSpec(valueField string, cfg llmgateway.ApplyConfig) (string, error) {
	if v, ok := resolveApplyConfigField(valueField, cfg); ok {
		return v, nil
	}
	return "", fmt.Errorf("unknown ValueField %q in LLMGatewayKeySpec; use Literal for constant values", valueField)
}

// ensureLLMAncestors walks every ancestor of ptr from root inward and creates
// any missing intermediate object. For example, for "/a/b/c" it ensures "/a"
// and then "/a/b" exist, so the final "add" patch for "/a/b/c" never fails
// because a parent is missing.
//
// Existence is checked against standardized JSON (hujson.Standardize strips
// JSONC comments and trailing commas) so that JSONC input never produces a
// false "missing" result that would cause an RFC 6902 "add" to replace an
// existing object.
func ensureLLMAncestors(v *hujson.Value, ptr, filePath string) error {
	segments := strings.Split(strings.TrimPrefix(ptr, "/"), "/")
	if len(segments) <= 1 {
		return nil // top-level key — no ancestors to create
	}
	// Standardize once for all existence checks in this call.
	standardized, err := standardizeJSONC(v, filePath)
	if err != nil {
		return err
	}

	ancestor := ""
	needsCreate := false
	for _, seg := range segments[:len(segments)-1] {
		ancestor += "/" + seg
		// Once a missing ancestor is found, all deeper paths are also absent
		// (we just created an empty object), so skip further existence checks.
		if !needsCreate && jsonPointerExists(standardized, ancestor) {
			continue
		}
		needsCreate = true
		patchDoc, err := json.Marshal([]llmPatchOp{{Op: "add", Path: ancestor, Value: json.RawMessage("{}")}})
		if err != nil {
			return fmt.Errorf("marshaling ancestor patch for %s in %s: %w", ancestor, filePath, err)
		}
		if err := v.Patch(patchDoc); err != nil {
			return fmt.Errorf("creating ancestor object %s in %s: %w", ancestor, filePath, err)
		}
	}
	return nil
}

// jsonPointerExists reports whether the JSON Pointer path resolves to a value
// in standard (non-JSONC) JSON data.
// data must already be standardized via hujson.Standardize.
func jsonPointerExists(data []byte, pointer string) bool {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return false
	}
	current := root
	for _, seg := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, ok := current.(map[string]any)
		if !ok {
			return false
		}
		current, ok = m[seg]
		if !ok {
			return false
		}
	}
	return true
}

// readOrInitFile reads path and returns its content.
// When the file is missing or empty it returns defaultContent instead.
// Returns an error only for real IO failures.
func readOrInitFile(path string, defaultContent []byte) ([]byte, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is a known tool config file location
	if err != nil {
		if os.IsNotExist(err) {
			return defaultContent, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if len(data) == 0 {
		return defaultContent, nil
	}
	return data, nil
}
