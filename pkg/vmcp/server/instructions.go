// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
)

// forwardedInstructions returns the text that instructions.forward adds to what
// identity reads when it connects, or "" when forward is not set: the
// instructions of the backends in capabilities, the identity's view, so it
// never holds those of a backend that is unhealthy or that the identity is not
// admitted to.
//
// A token bound to one MCP call gets only the instructions of the server its
// entry names, as its list call gets only that server's items (see
// callBinding.serveListCall).
func (s *Server) forwardedInstructions(
	ctx context.Context, identity *auth.Identity, capabilities core.DiscoverCapabilities,
) string {
	if s.config.Instructions == nil || s.config.Instructions.Forward == nil {
		return ""
	}
	backends := capabilities.BackendInstructions
	if identity != nil {
		if token, _ := s.callBinding.binding.Token(identity.Claims); token != nil {
			backends = map[string]string{token.Entry.Server: backends[token.Entry.Server]}
		}
	}
	text, leftOut := s.config.Instructions.Forward.Text(backends)
	for _, backendID := range leftOut {
		if _, warned := s.leftOutInstructions.LoadOrStore(backendID, true); !warned {
			slog.WarnContext(ctx, "leaving out the instructions of a backend: they do not fit in instructions.forward.maxLength",
				"backend", backendID)
		}
	}
	return text
}

// initializeInstructions returns forwardedInstructions for r, a Legacy
// initialize that has been answered with the header answer. The instructions
// middleware calls it (see mcpparser.InstructionsMiddlewareParams.Forwarded),
// because the SDK gives no way to set the instructions of one session. The
// session registration has just listed the caller's tools from the same view,
// so this reads the view from the cache that server.New installs, and asks the
// backends again only if the view is not cached (see
// aggregator.NewCachingAggregator).
//
// The text is empty when the registration failed: the session is terminated
// then, so asking the backends again would only delay the client. It is also
// empty when the view cannot be read, so forwarding alone never fails a connect.
func (s *Server) initializeInstructions(r *http.Request, answer http.Header) string {
	ctx := r.Context()
	if _, err := s.vmcpSessionMgr.LookupOwner(ctx, answer.Get("Mcp-Session-Id")); err != nil {
		slog.DebugContext(ctx, "not forwarding backend instructions: looking up the session failed", "error", err)
		return ""
	}
	identity, _ := auth.IdentityFromContext(ctx)
	capabilities, err := s.core.Discover(ctx, identity)
	if err != nil {
		slog.DebugContext(ctx, "not forwarding backend instructions: discovering capabilities failed", "error", err)
		return ""
	}
	return s.forwardedInstructions(ctx, identity, capabilities)
}
