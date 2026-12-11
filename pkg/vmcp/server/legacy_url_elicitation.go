// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive-core/mcpcompat/server"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/conversion"
	"github.com/stacklok/toolhive/pkg/vmcp/server/internal/wireerr"
)

// legacyToolCallError renders a tools/call failure on a Legacy (2025-11-25)
// session. It returns the (result, error) pair for the tool handler to hand
// straight back: either a tool result with a nil error, or a nil result with a
// bare *jsonrpc.Error (package wireerr says why it must stay unwrapped).
//
// The order matches writeModernToolCallFailure:
//   - An authorization denial renders as the deny tool result.
//   - A URL elicitation answer renders as -32042 on a session that accepts
//     URL mode (legacySessionAcceptsURLElicitation), and otherwise through
//     conversion.ErrorToToolResult, whose fallback carries the answer's
//     LegacyFallback: the elicitation messages and never the URL, unless the
//     embedder supplied its own text.
//   - A delegated authorization requirement renders as an isError tool result
//     naming only the provider.
//   - An unavailable delegated credential renders as -32603 with a fixed
//     message.
//   - Everything else renders through conversion.ErrorToToolResult.
//
// ctx is the request context, whose audit denial marker an authorization
// denial marks (markAuthorizationDenial). session is the session
// ClientSessionFromContext returns, and may be nil.
func legacyToolCallError(ctx context.Context, session server.ClientSession, err error) (*mcp.CallToolResult, error) {
	if errors.Is(err, vmcp.ErrAuthorizationFailed) {
		markAuthorizationDenial(ctx, err)
		return conversion.ErrorToToolResult(err), nil
	}
	if answer, ok := vmcp.URLElicitationFromError(err); ok {
		if legacySessionAcceptsURLElicitation(session) {
			return nil, legacyURLElicitationRequiredError(answer)
		}
		return conversion.ErrorToToolResult(err), nil
	}
	var authReq *authtypes.DelegatedAuthRequiredError
	if errors.As(err, &authReq) && authReq != nil {
		return conversion.ErrorToToolResult(authReq), nil
	}
	if authtypes.DelegatedCredentialError(err) == authtypes.ErrDelegatedCredentialUnavailable {
		return nil, delegatedCredentialUnavailableError()
	}
	return conversion.ErrorToToolResult(err), nil
}

// delegatedCredentialUnavailableError is the bare -32603 a Legacy handler
// returns for an unavailable delegated credential. The message is fixed so no
// wrapped transport or workflow detail reaches the client.
func delegatedCredentialUnavailableError() error {
	return wireerr.InternalError(authtypes.ErrDelegatedCredentialUnavailable.Error())
}

// legacySessionAcceptsURLElicitation reports whether a URL elicitation may be
// sent on session: it negotiated 2025-11-25, the only revision that defines
// -32042, and its client declared elicitation.url. Both facts must be known.
// A rehydrated session, whose initialize this instance did not see, reports
// neither, so it gets the fallback: MCP forbids sending an elicitation mode
// the client did not declare, and vMCP cannot tell that it did.
func legacySessionAcceptsURLElicitation(session server.ClientSession) bool {
	versioned, ok := session.(server.SessionWithProtocolVersion)
	if !ok {
		return false
	}
	if version, known := versioned.NegotiatedProtocolVersion(); !known || version != mcpparser.MCPVersionLegacy {
		return false
	}
	declaring, ok := session.(server.SessionWithClientCapabilities)
	if !ok {
		return false
	}
	caps, known := declaring.DeclaredClientCapabilities()
	return known && caps.Elicitation != nil && caps.Elicitation.URL != nil
}

// legacyURLElicitation is one entry of the -32042 error's data.elicitations:
// MCP 2025-11-25 ElicitRequestURLParams.
type legacyURLElicitation struct {
	Mode          string `json:"mode"`
	ElicitationID string `json:"elicitationId"`
	URL           string `json:"url"`
	Message       string `json:"message"`
}

// legacyURLElicitationRequiredError builds the MCP 2025-11-25
// URLElicitationRequiredError: code -32042 with data.elicitations listing
// every elicitation in the answer, in order.
func legacyURLElicitationRequiredError(answer *vmcp.URLElicitationRequiredError) error {
	elicitations := answer.Elicitations()
	entries := make([]legacyURLElicitation, 0, len(elicitations))
	for _, e := range elicitations {
		entries = append(entries, legacyURLElicitation{
			Mode:          elicitationModeURL,
			ElicitationID: e.ElicitationID(),
			URL:           e.URL(),
			Message:       e.Message(),
		})
	}
	// Marshal cannot fail: the value holds only strings.
	data, _ := json.Marshal(struct {
		Elicitations []legacyURLElicitation `json:"elicitations"`
	}{Elicitations: entries})
	return wireerr.URLElicitationRequired(data)
}
