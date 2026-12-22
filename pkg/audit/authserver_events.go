// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import "github.com/stacklok/toolhive/pkg/authserver/authaudit"

// Event types the embedded authorization server writes through an
// AuthServerAuditor, defined in pkg/authserver/authaudit and repeated here so
// audit configs and their readers find them next to the other event types.
const (
	// EventTypeAuthServerTokenIssue is authaudit.EventTypeTokenIssue.
	EventTypeAuthServerTokenIssue = authaudit.EventTypeTokenIssue
	// EventTypeAuthServerTokenRefresh is authaudit.EventTypeTokenRefresh.
	EventTypeAuthServerTokenRefresh = authaudit.EventTypeTokenRefresh
	// EventTypeAuthServerTokenExchange is authaudit.EventTypeTokenExchange.
	EventTypeAuthServerTokenExchange = authaudit.EventTypeTokenExchange
	// EventTypeAuthServerUserCreate is authaudit.EventTypeUserCreate.
	EventTypeAuthServerUserCreate = authaudit.EventTypeUserCreate
	// EventTypeAuthServerUpstreamLoginComplete is
	// authaudit.EventTypeUpstreamLoginComplete.
	EventTypeAuthServerUpstreamLoginComplete = authaudit.EventTypeUpstreamLoginComplete
	// EventTypeAuthServerAuthCodeIssue is authaudit.EventTypeAuthCodeIssue.
	EventTypeAuthServerAuthCodeIssue = authaudit.EventTypeAuthCodeIssue
	// EventTypeAuthServerAuthorizationRequest is
	// authaudit.EventTypeAuthorizationRequest.
	EventTypeAuthServerAuthorizationRequest = authaudit.EventTypeAuthorizationRequest
	// EventTypeAuthServerConsentDecide is authaudit.EventTypeConsentDecide.
	EventTypeAuthServerConsentDecide = authaudit.EventTypeConsentDecide
	// EventTypeAuthServerClientRegister is authaudit.EventTypeClientRegister.
	EventTypeAuthServerClientRegister = authaudit.EventTypeClientRegister
	// EventTypeAuthServerDeviceAuthorizationRequest is
	// authaudit.EventTypeDeviceAuthorizationRequest.
	EventTypeAuthServerDeviceAuthorizationRequest = authaudit.EventTypeDeviceAuthorizationRequest
	// EventTypeAuthServerDeviceAuthorizationApprove is
	// authaudit.EventTypeDeviceAuthorizationApprove.
	EventTypeAuthServerDeviceAuthorizationApprove = authaudit.EventTypeDeviceAuthorizationApprove
	// EventTypeAuthServerUpstreamTokenRefresh is
	// authaudit.EventTypeUpstreamTokenRefresh.
	EventTypeAuthServerUpstreamTokenRefresh = authaudit.EventTypeUpstreamTokenRefresh
	// EventTypeAuthServerGrantRevoke is authaudit.EventTypeGrantRevoke.
	EventTypeAuthServerGrantRevoke = authaudit.EventTypeGrantRevoke
)

// ComponentAuthServer is the component an AuthServerAuditor names on its
// events, and on the summaries of a refusal limiter it builds itself, when
// its Config sets no Component.
const ComponentAuthServer = "toolhive-authserver"

// MetadataExtraKeySuppressedRepeats holds, on an auth server event, the
// number of identical events the server did not write since the last one it
// wrote (authaudit.Event.SuppressedRepeats). toolhive-core reserves
// "suppressed" for its refusal summaries, so this key is distinct.
const MetadataExtraKeySuppressedRepeats = "suppressed_repeats"

// authServerEventTypes lists every event type an AuthServerAuditor writes.
// Config.Validate accepts each of them, since one audit config can serve the
// MCP auditor and the auth server auditor together.
var authServerEventTypes = []string{
	EventTypeAuthServerTokenIssue,
	EventTypeAuthServerTokenRefresh,
	EventTypeAuthServerTokenExchange,
	EventTypeAuthServerUserCreate,
	EventTypeAuthServerUpstreamLoginComplete,
	EventTypeAuthServerAuthCodeIssue,
	EventTypeAuthServerAuthorizationRequest,
	EventTypeAuthServerConsentDecide,
	EventTypeAuthServerClientRegister,
	EventTypeAuthServerDeviceAuthorizationRequest,
	EventTypeAuthServerDeviceAuthorizationApprove,
	EventTypeAuthServerUpstreamTokenRefresh,
	EventTypeAuthServerGrantRevoke,
}
