// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authaudit defines the contract between the embedded authorization
// server and the auditor that writes its audit events: the TokenAuditor
// interface the server's handlers call, and the event types they write.
//
// It imports only toolhive-core's audit package and net/http, so any package
// of the auth server can depend on it. pkg/audit's AuthServerAuditor
// implements TokenAuditor; an embedder can supply its own implementation.
package authaudit

import (
	"net/http"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// Event types the embedded authorization server writes. They follow the
// auth_server.<resource>.<verb> shape: a refused or failed action keeps its
// type and carries another outcome, so a rule that selects a type sees every
// outcome of that action.
const (
	// EventTypeTokenIssue is written when the token endpoint redeems an
	// authorization code: outcome success when it issues an access token,
	// denied when it refuses the request, and error when it fails.
	EventTypeTokenIssue = "auth_server.token.issue" //nolint:gosec // G101: an event type name, not a credential.
	// EventTypeTokenRefresh is written when the token endpoint handles a
	// refresh_token grant, with the same outcomes as EventTypeTokenIssue.
	EventTypeTokenRefresh = "auth_server.token.refresh" //nolint:gosec // G101: an event type name, not a credential.
)

// TokenAuditor writes the audit events of the token endpoint. The handler
// calls it after the response is written, so an implementation cannot change
// the response; it must not block for long, and must be safe for concurrent
// use. Every value it is handed is an identifier, never a token, an
// authorization code, a PKCE verifier or a client secret.
type TokenAuditor interface {
	// TokenIssued writes eventType with outcome success for the access token
	// the token request r issued to actor. tokenID is the token's jti claim,
	// or empty when it could not be read, and details are identifiers that
	// describe the grant.
	TokenIssued(r *http.Request, eventType string, actor coreaudit.Actor, tokenID string, details map[string]string)
	// TokenRefused writes eventType as a refusal of the token request r by
	// actor, with reason, such as an OAuth error code.
	TokenRefused(r *http.Request, eventType string, actor coreaudit.Actor, reason string)
	// TokenFailed writes eventType with outcome error for the token request
	// r, which the server failed to serve, with reason.
	TokenFailed(r *http.Request, eventType string, actor coreaudit.Actor, reason string)
}
