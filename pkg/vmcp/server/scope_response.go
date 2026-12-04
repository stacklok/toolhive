// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/server/sessionmanager"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
	sessiontypes "github.com/stacklok/toolhive/pkg/vmcp/session/types"
)

// ScopeClientProfile identifies one explicitly verified client implementation.
// It selects response encoding only and never grants authorization.
type ScopeClientProfile = config.ScopeClientProfile

// ScopeChallengeConfig controls incoming scope-refusal encoding independently
// of the core's authorization policy. Auto recognizes exact configured profiles;
// missing or unknown client information falls back to standard HTTP challenges.
type ScopeChallengeConfig struct {
	ResourceURL string
	// ResponseMode is http (default), tool-result, or auto.
	ResponseMode      string
	ToolResultClients []ScopeClientProfile
}

func (c *ScopeChallengeConfig) clone() *ScopeChallengeConfig {
	if c == nil {
		return nil
	}
	cloned := *c
	cloned.ToolResultClients = slices.Clone(c.ToolResultClients)
	return &cloned
}

func (c *ScopeChallengeConfig) sessionManagerConfig(cfg *sessionmanager.FactoryConfig) *sessionmanager.FactoryConfig {
	copied := *cfg
	if c != nil && c.ResponseMode == "auto" && copied.Base != nil {
		copied.Base = vmcpsession.NewDecoratingFactory(copied.Base, captureScopeClient)
	}
	return &copied
}

func (c *ScopeChallengeConfig) toolResult(client ScopeClientProfile) bool {
	return c.ResponseMode == "tool-result" ||
		(c.ResponseMode == "auto" && validScopeClient(client) && slices.Contains(c.ToolResultClients, client))
}

func validScopeClient(client ScopeClientProfile) bool {
	return client.Valid()
}

func scopeClientInfo(info map[string]interface{}) ScopeClientProfile {
	name, _ := info["name"].(string)
	version, _ := info["version"].(string)
	client := ScopeClientProfile{Name: name, Version: version}
	if !validScopeClient(client) {
		return ScopeClientProfile{}
	}
	return client
}

func (cfg *Config) validateScopeExecution() error {
	if cfg.ScopeAuthorization != nil && (cfg.CodeModeConfig != nil || cfg.OptimizerConfig != nil) {
		return fmt.Errorf("%w: scope challenges do not support optimizer or code mode", vmcp.ErrInvalidConfig)
	}
	return nil
}

func validateScopeServing(cfg *ServerConfig) error {
	if cfg.ScopeAuthorization == nil && cfg.ScopeChallenge == nil {
		return nil
	}
	if cfg.ScopeAuthorization == nil || cfg.ScopeChallenge == nil {
		return fmt.Errorf("%w: scope policy and challenge configuration are both required", vmcp.ErrInvalidConfig)
	}
	if err := cfg.ScopeAuthorization.Validate(); err != nil {
		return fmt.Errorf("%w: %w", vmcp.ErrInvalidConfig, err)
	}
	if cfg.AuthMiddleware == nil || cfg.AuthInfoHandler == nil {
		return fmt.Errorf("%w: scope challenges require authentication and protected resource metadata", vmcp.ErrInvalidConfig)
	}
	if cfg.SessionManagerConfig.OptimizerConfig != nil || cfg.SessionManagerConfig.OptimizerFactory != nil {
		return fmt.Errorf("%w: scope challenges do not support optimizer", vmcp.ErrInvalidConfig)
	}
	if _, err := scopeMetadataURL(cfg.ScopeChallenge.ResourceURL); err != nil {
		return fmt.Errorf("%w: %w", vmcp.ErrInvalidConfig, err)
	}
	return cfg.ScopeChallenge.validate()
}

func (c *ScopeChallengeConfig) validate() error {
	return config.ValidateScopeResponse(c.ResponseMode, c.ToolResultClients)
}

// captureScopeClient runs on the new, unshared session before the manager
// persists and caches it. Restores retain their stored profile instead.
func captureScopeClient(ctx context.Context, sess sessiontypes.MultiSession) (sessiontypes.MultiSession, error) {
	parsed := mcpparser.GetParsedMCPRequest(ctx)
	if parsed != nil && parsed.Method == "initialize" {
		info, _ := parsed.Arguments["clientInfo"].(map[string]interface{})
		client := scopeClientInfo(info)
		if client != (ScopeClientProfile{}) {
			sess.SetMetadata(sessionmanager.MetadataKeyClientName, client.Name)
			sess.SetMetadata(sessionmanager.MetadataKeyClientVersion, client.Version)
		}
	}
	return sess, nil
}

// legacyScopeClient runs after ownership, without backend restoration or a TTL refresh.
func (s *Server) legacyScopeClient(r *http.Request) (ScopeClientProfile, error) {
	if s.config.ScopeChallenge.ResponseMode != "auto" {
		return ScopeClientProfile{}, nil
	}
	id, err := sessionbinding.RequestID(r, "")
	if err != nil || id == "" {
		return ScopeClientProfile{}, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	metadata, err := s.sessionDataStorage.LoadMetadata(ctx, id)
	if err != nil {
		return ScopeClientProfile{}, err
	}
	if metadata[sessionmanager.MetadataKeyTerminated] == sessionmanager.MetadataValTrue {
		return ScopeClientProfile{}, transportsession.ErrSessionNotFound
	}
	return scopeClientInfo(map[string]interface{}{
		"name": metadata[sessionmanager.MetadataKeyClientName], "version": metadata[sessionmanager.MetadataKeyClientVersion],
	}), nil
}
