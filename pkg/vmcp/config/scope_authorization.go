// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// Valid reports whether a profile can safely select a scope-refusal encoding.
func (c ScopeClientProfile) Valid() bool {
	return strings.TrimSpace(c.Name) != "" && utf8.RuneCountInString(c.Name) <= 128 &&
		strings.TrimSpace(c.Version) != "" && utf8.RuneCountInString(c.Version) <= 128
}

// Validate checks the complete policy and refusal encoding. Enclosing OIDC and
// execution settings are checked separately by ValidateScopeAuthorization.
func (c *ScopeAuthorizationConfig) Validate() error {
	if c == nil {
		return nil
	}
	if err := c.ScopeAuthorizationConfig.Validate(); err != nil {
		return err
	}
	return ValidateScopeResponse(c.ResponseMode, c.ToolResultClients)
}

// ValidateScopeResponse validates the response selection shared by configuration
// adapters and library callers. Profiles affect formatting only, never access.
func ValidateScopeResponse(mode string, clients []ScopeClientProfile) error {
	switch mode {
	case "", "http", "tool-result", "auto":
	default:
		return fmt.Errorf("%w: response mode must be http, tool-result, or auto", vmcp.ErrInvalidConfig)
	}
	if len(clients) > 64 {
		return fmt.Errorf("%w: at most 64 scope client profiles are allowed", vmcp.ErrInvalidConfig)
	}
	seen := map[ScopeClientProfile]bool{}
	for _, client := range clients {
		if !client.Valid() || seen[client] {
			return fmt.Errorf("%w: scope client profiles require distinct names and versions of 1–128 characters", vmcp.ErrInvalidConfig)
		}
		seen[client] = true
	}
	return nil
}

// ValidateScopeAuthorization validates the opt-in scope policy after an adapter
// resolves OIDC references. It leaves configurations without the field unchanged.
func ValidateScopeAuthorization(cfg *Config) error {
	if cfg == nil || cfg.IncomingAuth == nil || cfg.IncomingAuth.ScopeAuthorization == nil {
		return nil
	}
	incoming := cfg.IncomingAuth
	if incoming.Type != IncomingAuthTypeOIDC || incoming.OIDC == nil {
		return fmt.Errorf("incomingAuth.scopeAuthorization requires OIDC authentication")
	}
	if !auth.IsAuthorizationHeader(incoming.OIDC.TokenHeader) {
		return fmt.Errorf("incomingAuth.scopeAuthorization requires the Authorization token header")
	}
	if _, err := ParseScopeResourceURL(incoming.OIDC.Resource); err != nil {
		return fmt.Errorf("incomingAuth.oidc.resource: %w", err)
	}
	if cfg.Optimizer != nil || (cfg.CodeMode != nil && cfg.CodeMode.Enabled) ||
		len(cfg.CompositeTools) > 0 || len(cfg.CompositeToolRefs) > 0 {
		return fmt.Errorf("incomingAuth.scopeAuthorization does not support optimizer, code mode, or composite tools")
	}
	if err := incoming.ScopeAuthorization.Validate(); err != nil {
		return fmt.Errorf("incomingAuth.scopeAuthorization: %w", err)
	}
	return nil
}

// ParseScopeResourceURL validates a gateway URL and returns an independently owned URL.
func ParseScopeResourceURL(resource string) (*url.URL, error) {
	u, err := url.Parse(resource)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("scope authorization requires a canonical HTTP(S) gateway resource URL")
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, fmt.Errorf("scope authorization resource URL must not contain dot path segments")
		}
	}
	return u, nil
}
