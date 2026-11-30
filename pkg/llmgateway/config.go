// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package llmgateway contains shared types for the LLM gateway feature,
// imported by both pkg/llm and pkg/client to avoid an import cycle.
package llmgateway

import (
	"net/url"
	"time"
)

// TokenHelperShellCommand is used by shell-invoked LLM gateway token helpers.
const TokenHelperShellCommand = "thv llm token" //nolint:gosec // command line, not a credential

// ClaudeCodeHelperTTL is written to settings.json as
// CLAUDE_CODE_API_KEY_HELPER_TTL_MS: how often Claude Code re-invokes the
// apiKeyHelper ("thv llm token"). Pinned to Claude Code's documented default so
// the cadence is deterministic rather than relying on the implicit default.
const ClaudeCodeHelperTTL = 5 * time.Minute

// LLMTokenRefreshWindow is how far before expiry the LLM gateway token source
// proactively refreshes. It is derived as 2x ClaudeCodeHelperTTL so that every
// helper invocation in the final window forces a refresh, meaning Claude Code
// never receives an about-to-expire token. The invariant
// LLMTokenRefreshWindow > ClaudeCodeHelperTTL is what makes this belt-and-
// suspenders pairing work; keep the two values in sync (guarded by a test).
const LLMTokenRefreshWindow = 2 * ClaudeCodeHelperTTL

// ClaudeDesktopHelperTTL is written to the Claude Desktop config as
// inferenceCredentialHelperTtlSec: how often Claude Desktop re-invokes the
// credential helper (a shim that runs "thv llm token"). Kept equal to
// ClaudeCodeHelperTTL so the same LLMTokenRefreshWindow invariant holds — every
// invocation in the final window forces a refresh, so Claude Desktop never
// receives an about-to-expire token.
const ClaudeDesktopHelperTTL = ClaudeCodeHelperTTL

// ClaudeDesktopHelperTimeout is written as inferenceCredentialHelperTimeoutSec:
// how long Claude Desktop waits for the credential helper to print a token
// before killing it. Sized to allow a silent OIDC refresh (cached refresh token
// → new access token) but not a full interactive re-auth, which "thv llm setup"
// performs up front so the steady-state helper call stays fast.
const ClaudeDesktopHelperTimeout = 30 * time.Second

// CodexHelperTTL is written to config.toml as
// [model_providers.<id>.auth].refresh_interval_ms: how often Codex re-invokes
// the token helper ("thv llm token"). Kept equal to ClaudeCodeHelperTTL so the
// same LLMTokenRefreshWindow invariant holds — every invocation in the final
// window forces a refresh, so Codex never receives an about-to-expire token.
const CodexHelperTTL = ClaudeCodeHelperTTL

// LLM gateway client modes. The single source of truth dispatched on in
// pkg/client (ConfigureLLMGateway/RevertLLMGateway) and pkg/llm
// (usesAnthropicBaseURL/warnCredentialHelperTools). Kept here so both packages
// reference one compiler-checked set of values rather than carrying private
// string copies that can drift.
const (
	// ModeDirect routes traffic through ANTHROPIC_BASE_URL / a token helper.
	ModeDirect = "direct"
	// ModeProxy routes traffic through a localhost reverse proxy.
	ModeProxy = "proxy"
	// ModeCredentialHelper routes traffic through a document + selector +
	// helper-script model (Claude Desktop's third-party inference surface).
	ModeCredentialHelper = "credential-helper" //nolint:gosec // G101: mode identifier, not a credential
	// ModeCodexAuth routes traffic through a custom model_provider written into
	// Codex's TOML config, using Codex's command-backed bearer-token auth
	// ([model_providers.<id>.auth]) to invoke the token helper directly (no
	// shell), rather than the JSON-Pointer LLMGatewayKeys mechanism the other
	// modes share.
	ModeCodexAuth = "codex-auth" //nolint:gosec // G101: mode identifier, not a credential
	// ModePi configures Pi's OpenAI-compatible and Anthropic providers in models.json.
	ModePi = "pi"
	// ModeVSCode configures VS Code's chatLanguageModels.json provider groups.
	ModeVSCode = "vscode"
	// ModeLaunch marks a client configured at launch time rather than through
	// its files: "thv llm run" starts the client as a child process with the
	// gateway settings passed as environment variables and arguments, routed
	// through an ephemeral localhost proxy. "thv llm setup" patches no files
	// for it and records nothing to revert.
	ModeLaunch = "launch"
)

// LaunchSpec is how to start a ModeLaunch client against the localhost proxy.
type LaunchSpec struct {
	// Client is the canonical client ID (e.g. "antigravity").
	Client string
	// Binary is the executable name, looked up on $PATH by the caller.
	Binary string
	// Env holds the KEY=VALUE entries to add to the child's environment. They
	// take precedence over the same keys in the parent environment.
	Env []string
	// Args are prepended to the user's arguments.
	Args []string
}

// ProxyOriginOf returns rawURL with its path, query, fragment, and userinfo
// stripped so only the scheme and host remain (the "origin"). Tools like
// Gemini CLI that append their own API path (e.g. /v1beta/...) need the
// origin rather than the full proxy base URL to avoid doubled path segments.
//
// Falls back to rawURL when:
//   - parsing fails, or
//   - the parsed URL has no Host (e.g. scheme-less "localhost:14000/v1" is
//     parsed by url.Parse as Scheme=localhost, Opaque=14000/v1 with no Host),
//     or
//   - the parsed URL has a non-empty Opaque field (opaque URI reference).
func ProxyOriginOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u == nil || u.Host == "" || u.Opaque != "" {
		return rawURL
	}
	origin := url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
	}
	return origin.String()
}

// ApplyConfig holds the values needed to configure a single tool's LLM
// gateway settings. Using a struct prevents positional-argument mistakes when
// the caller has multiple similar string values in scope.
type ApplyConfig struct {
	GatewayURL         string // direct-mode: URL of the upstream LLM gateway
	AnthropicBaseURL   string // direct-mode: effective ANTHROPIC_BASE_URL (gateway + optional path prefix)
	ProxyBaseURL       string // proxy-mode: URL of the localhost reverse proxy
	TokenHelperCommand string // direct-mode: shell command that prints a fresh token
	// TokenHelperPath and TokenHelperArgs are the argv-form of the token helper,
	// for config formats where auth invokes an executable directly (no shell) —
	// e.g. Codex's [model_providers.<id>.auth] command/args table.
	TokenHelperPath string
	TokenHelperArgs []string
	TLSSkipVerify   bool // when true, instruct the tool to skip TLS verification
	// Models is the optional explicit model list written to clients that support
	// a model override (e.g. Claude Desktop's inferenceModels). Empty means the
	// client falls back to gateway-side model auto-discovery.
	Models []string
	// DiscoveredModels contains model IDs returned by the authenticated gateway
	// discovery request. It is used only by integrations that require an explicit
	// model catalogue, such as VS Code's customendpoint provider.
	DiscoveredModels []string
	// DiscoveredModelContextWindows contains positive context sizes from gateway
	// discovery for Pi's model catalogue. Missing entries use Pi's default.
	DiscoveredModelContextWindows map[string]int
	// AnthropicModels and AnthropicModelContextWindows contain the separately
	// discovered Anthropic model catalogue for Pi. Sizes are max_input_tokens.
	AnthropicModels              []string
	AnthropicModelContextWindows map[string]int
	// AnthropicModelReasoning is true for Anthropic models with a supported
	// thinking mode. Missing entries use Pi's default.
	AnthropicModelReasoning map[string]bool
	// AnthropicModelAdaptive marks models that accept adaptive thinking; Pi
	// otherwise sends budget-based thinking for reasoning models.
	AnthropicModelAdaptive map[string]bool
	// ShortPromptCache opts supported clients out of ToolHive's one-hour
	// prompt-cache lifetime and restores their shorter default.
	ShortPromptCache bool
	// BedrockCompat and the per-tier Bedrock model IDs configure Claude Code for a
	// gateway that forwards to AWS Bedrock (BedrockCompat also gates the Codex
	// fields below). When BedrockCompat is true, Claude Code is configured with
	// CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 (Bedrock rejects the experimental
	// anthropic-beta headers) and the per-tier model IDs.
	// The caller (pkg/llm) resolves tier selection and the optional "[1m]"
	// suffix; pkg/client only writes the resolved values. An empty tier is left
	// unpinned. All are empty/false for non-Bedrock setups.
	BedrockCompat      bool
	BedrockHaikuModel  string
	BedrockOpusModel   string
	BedrockSonnetModel string
	BedrockFableModel  string
	// BedrockCodexModel and the fields after it configure Codex for a gateway
	// that serves Bedrock's OpenAI-compatible API. They apply only when
	// BedrockCompat is true and BedrockCodexModel is non-empty: Codex's
	// config.toml then gets BedrockCodexModel as the top-level model,
	// web_search = "disabled" (Bedrock rejects Codex's hosted web_search tool
	// mid-stream), the context window as model_context_window when positive
	// (Codex has no built-in metadata for Bedrock model IDs), and the background
	// memory models as memories.consolidation_model and memories.extract_model.
	// pkg/llm maps Codex's sol, terra and luna tiers onto these; pkg/client only
	// writes them.
	BedrockCodexModel              string
	BedrockCodexContextWindow      int
	BedrockCodexConsolidationModel string
	BedrockCodexExtractModel       string
	// ClearBedrockKeys makes a setup that writes no Bedrock settings remove the
	// Bedrock keys from Claude Code's and Codex's config. pkg/llm sets it when
	// the client's previous setup wrote them. Otherwise any value under those
	// keys is the user's own, so it is left alone.
	ClearBedrockKeys bool
}
