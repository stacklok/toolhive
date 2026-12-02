// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// Valid reports whether a profile can safely select a scope-refusal encoding.
func (c ScopeClientProfile) Valid() bool {
	return strings.TrimSpace(c.Name) != "" && len(c.Name) <= 128 &&
		strings.TrimSpace(c.Version) != "" && len(c.Version) <= 128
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
			return fmt.Errorf("%w: scope client profiles require distinct names and versions of 1–128 bytes", vmcp.ErrInvalidConfig)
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
	auth := cfg.IncomingAuth
	if auth.Type != IncomingAuthTypeOIDC || auth.OIDC == nil {
		return fmt.Errorf("incomingAuth.scopeAuthorization requires OIDC authentication")
	}
	if err := validateScopeResource(auth.OIDC.Resource); err != nil {
		return err
	}
	if cfg.Optimizer != nil || (cfg.CodeMode != nil && cfg.CodeMode.Enabled) ||
		len(cfg.CompositeTools) > 0 || len(cfg.CompositeToolRefs) > 0 {
		return fmt.Errorf("incomingAuth.scopeAuthorization does not support optimizer, code mode, or composite tools")
	}
	policy := auth.ScopeAuthorization
	if err := policy.Validate(); err != nil {
		return fmt.Errorf("incomingAuth.scopeAuthorization: %w", err)
	}
	return ValidateScopeResponse(policy.ResponseMode, policy.ToolResultClients)
}

func validateScopeResource(resource string) error {
	u, err := url.Parse(resource)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("incomingAuth.scopeAuthorization requires incomingAuth.oidc.resource to be a canonical HTTP(S) gateway URL")
	}
	return nil
}
