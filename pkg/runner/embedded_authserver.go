// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/stacklok/toolhive/pkg/audit"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
)

// newEmbeddedAuthServer builds the run's embedded authorization server from
// Config.EmbeddedAuthServerConfig. When the run configures audit, the server
// writes its audit events through an auth server auditor built from the same
// audit config as the MCP audit middleware, so both reach the same log.
func (r *Runner) newEmbeddedAuthServer(ctx context.Context) error {
	if auditConfig := r.Config.GetAuditConfig(); auditConfig != nil {
		auditor, err := audit.NewAuthServerAuditor(auditConfig)
		if err != nil {
			return fmt.Errorf("failed to create embedded auth server auditor: %w", err)
		}
		r.authServerAuditor = auditor
	}

	opts := []authserverrunner.EmbeddedAuthServerOption{authserverrunner.WithListenerHost(r.bindHost())}
	// Passed only when set: a nil *AuthServerAuditor in the auditor interface
	// would not compare equal to nil.
	if r.authServerAuditor != nil {
		opts = append(opts, authserverrunner.WithAuditor(r.authServerAuditor))
	}
	server, err := authserverrunner.NewEmbeddedAuthServer(ctx, r.Config.EmbeddedAuthServerConfig, opts...)
	if err != nil {
		r.closeAuthServerAuditor()
		return fmt.Errorf("failed to create embedded auth server: %w", err)
	}
	r.embeddedAuthServer = server
	return nil
}

// closeEmbeddedAuthServer closes the embedded authorization server and then
// its auditor. Both closes are idempotent, so Cleanup may close them again.
func (r *Runner) closeEmbeddedAuthServer() {
	if err := r.embeddedAuthServer.Close(); err != nil {
		slog.Warn("failed to close embedded auth server", "error", err)
	}
	r.closeAuthServerAuditor()
}

// closeAuthServerAuditor closes the embedded auth server's auditor, if any.
func (r *Runner) closeAuthServerAuditor() {
	if err := r.authServerAuditor.Close(); err != nil {
		slog.Warn("failed to close embedded auth server auditor", "error", err)
	}
}
