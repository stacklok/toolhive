// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authaudit defines the contract between the embedded authorization
// server and the auditor that writes its audit events: the Auditor interface
// the server calls, the event types it writes, and the pieces of the event
// schema that more than one package of the server builds events with (the
// shared target types and target extra keys, and the UserActor helper).
//
// It imports only toolhive-core's audit package and the standard library, so
// any package of the auth server can depend on it. pkg/audit's
// AuthServerAuditor implements Auditor; an embedder can supply its own
// implementation.
package authaudit

import (
	"context"
	"net/http"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// Event types the embedded authorization server writes. They follow the
// auth_server.<resource>.<verb> shape: a refused or failed action keeps its
// type and carries another outcome, so a rule that selects a type sees every
// outcome of that action.
const (
	// EventTypeTokenIssue is written when the token endpoint issues an access
	// token for the authorization_code, device_code, client_credentials or
	// jwt-bearer grant: outcome success when it issues one, denied when it
	// refuses the request, and error when it fails.
	EventTypeTokenIssue = "auth_server.token.issue" //nolint:gosec // G101: an event type name, not a credential.
	// EventTypeTokenRefresh is written when the token endpoint handles a
	// refresh_token grant, with the same outcomes as EventTypeTokenIssue.
	EventTypeTokenRefresh = "auth_server.token.refresh" //nolint:gosec // G101: an event type name, not a credential.
	// EventTypeTokenExchange is written when the token endpoint handles an
	// RFC 8693 token exchange that issues an access token, with the same
	// outcomes as EventTypeTokenIssue. A success carries the delegation chain
	// of the issued token.
	EventTypeTokenExchange = "auth_server.token.exchange" //nolint:gosec // G101: an event type name, not a credential.
	// EventTypeUserCreate is written when a login creates a ToolHive user for
	// an upstream identity seen for the first time.
	EventTypeUserCreate = "auth_server.user.create"
	// EventTypeUpstreamLoginComplete is written once for each upstream login
	// leg the server completes, and with outcome failure or denied when the
	// leg fails.
	EventTypeUpstreamLoginComplete = "auth_server.upstream_login.complete"
	// EventTypeAuthCodeIssue is written when the server issues an
	// authorization code at the end of a login.
	EventTypeAuthCodeIssue = "auth_server.auth_code.issue"
	// EventTypeAuthorizationRequest is written when /oauth/authorize or the
	// connect entry point starts an authorization (outcome success, by the
	// anonymous actor on an open endpoint), and when either refuses a request
	// (outcome denied) or fails to serve it (outcome error) before anything
	// is stored.
	EventTypeAuthorizationRequest = "auth_server.authorization.request"
	// EventTypeConsentDecide is written when the browser approves (success)
	// or declines (denied) the consent page of a pending authorization, by
	// the anonymous actor on an open endpoint, and when /oauth/consent refuses
	// the form before taking the decision (denied, or error for a server
	// failure).
	EventTypeConsentDecide = "auth_server.consent.decide"
	// EventTypeClientRegister is written when /oauth/register registers a
	// client (success, by the anonymous actor on an open endpoint), refuses a
	// registration (denied) or fails to serve it (error).
	EventTypeClientRegister = "auth_server.client.register"
	// EventTypeDeviceAuthorizationRequest is written when
	// /oauth/device_authorization issues a device request (success, by the
	// client's service account, or by the anonymous actor on an open endpoint
	// for a public client), refuses one (denied) or fails to serve it
	// (error).
	EventTypeDeviceAuthorizationRequest = "auth_server.device_authorization.request"
	// EventTypeDeviceAuthorizationApprove is written when a signed-in user
	// approves (success) or declines (denied) a pending device request, and as
	// a refusal when a submitted user code matches no pending request.
	EventTypeDeviceAuthorizationApprove = "auth_server.device_authorization.approve"
	// EventTypeUpstreamTokenRefresh is written once for each refresh of a
	// session's upstream tokens that reaches the upstream provider.
	EventTypeUpstreamTokenRefresh = "auth_server.upstream_token.refresh" //nolint:gosec // G101: an event type, not a credential.
	// EventTypeGrantRevoke is written when the refresh guard revokes a grant
	// whose upstream credential can no longer be used: outcome success when
	// the revocation succeeded, error when it failed.
	EventTypeGrantRevoke = "auth_server.grant.revoke"
)

// Target types and target extra keys that events of more than one package of
// the auth server share. They are part of the event schema docs/middleware.md
// documents.
const (
	// TargetTypeAccessToken is a token the server issued. Its id is the
	// token's jti claim.
	TargetTypeAccessToken = "access_token"
	// TargetTypeTokenEndpoint is the target of a token request that issued
	// no token: a refusal or an error of the token endpoint.
	TargetTypeTokenEndpoint = "token_endpoint"
	// KeyUpstreamProvider names the upstream provider in a target's extra.
	KeyUpstreamProvider = "upstream_provider"
)

// UserActor returns the actor of an event about the ToolHive user userID,
// whose tokens issuer issues, acting through clientID when it is not empty.
func UserActor(userID, issuer, clientID string) coreaudit.Actor {
	var opts []coreaudit.ActorOption
	if clientID != "" {
		opts = append(opts, coreaudit.WithActorClientID(clientID))
	}
	return coreaudit.NewUserActor(userID, issuer, opts...)
}

// Event is one audit event of the auth server, written through
// Auditor.Record. Every value in it is an identifier, never a token, an
// authorization code, a device or user code, a PKCE verifier, an assertion or
// a client secret.
type Event struct {
	// Type is the event type, one of the EventType constants.
	Type string
	// Outcome is coreaudit.OutcomeSuccess, OutcomeFailure, OutcomeDenied or
	// OutcomeError. An event with outcome denied is written as a refusal.
	Outcome string
	// Actor is who acted: the ToolHive user, a service account, or, for a
	// refusal before the caller is known, the anonymous actor with the client
	// id the request claims.
	Actor coreaudit.Actor
	// Target is what the event acted on.
	Target coreaudit.Target
	// Reason is a lower snake case reason, such as an OAuth error code. It is
	// written only when coreaudit.IsValidReason accepts it.
	Reason string
	// Delegation is the RFC 8693 delegation chain of the token the event is
	// about, or nil.
	Delegation *coreaudit.DelegationChain
	// OpenEndpoint marks an action on an endpoint that is unauthenticated by
	// design, such as /oauth/register or /oauth/authorize. It is what lets an
	// anonymous actor record outcome success (toolhive-core's
	// audit.WithOpenEndpoint). Set it only on the events of such an endpoint.
	// Only an anonymous success carries the mark; a refusal or an event of a
	// known actor is written without it.
	OpenEndpoint bool
	// SuppressedRepeats is the number of events identical to this one (same
	// type, actor, target and reason) that the server did not write since
	// the last one it wrote, because it bounds how often such an event
	// repeats. It is written as metadata.extra.suppressed_repeats when not
	// zero.
	SuppressedRepeats int
}

// Auditor writes every audit event of the auth server. The server calls it
// after the action it describes, so an implementation cannot change a
// response; it must not block for long, and must be safe for concurrent use.
type Auditor interface {
	// Record writes event. r is the HTTP request that caused it, whose
	// connection is the event's source, or nil when no request did, as for an
	// upstream refresh that outlives the request that started it. ctx is the
	// context of the action, which carries the request id.
	Record(ctx context.Context, r *http.Request, event Event)
}
