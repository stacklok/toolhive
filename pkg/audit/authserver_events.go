// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

// Event types the embedded authorization server writes through an
// AuthServerAuditor. They follow the auth_server.<resource>.<verb> shape: a
// refused or failed action keeps its type and carries another outcome, so a
// rule that selects a type sees every outcome of that action.
const (
	// EventTypeAuthServerTokenIssue is written when the token endpoint
	// redeems an authorization code: outcome success when it issues an access
	// token, denied when it refuses the request, and error when it fails.
	EventTypeAuthServerTokenIssue = "auth_server.token.issue" //nolint:gosec // G101: an event type name, not a credential.
	// EventTypeAuthServerTokenRefresh is written when the token endpoint
	// handles a refresh_token grant, with the same outcomes as
	// EventTypeAuthServerTokenIssue.
	EventTypeAuthServerTokenRefresh = "auth_server.token.refresh" //nolint:gosec // G101: an event type name, not a credential.
)

// ComponentAuthServer is the component an AuthServerAuditor names on its
// events, and on the summaries of a refusal limiter it builds itself, when
// its Config sets no Component.
const ComponentAuthServer = "toolhive-authserver"

// authServerEventTypes lists every event type an AuthServerAuditor writes.
// Config.Validate accepts each of them, since one audit config can serve the
// MCP auditor and the auth server auditor together.
var authServerEventTypes = []string{
	EventTypeAuthServerTokenIssue,
	EventTypeAuthServerTokenRefresh,
}

// Target types of the auth server's events.
const (
	// targetTypeAccessToken is the target of a token the server issued. Its
	// id is the access token's jti claim.
	targetTypeAccessToken = "access_token"
	// targetTypeTokenEndpoint is the target of a token request that issued
	// no token.
	targetTypeTokenEndpoint = "token_endpoint"
)
