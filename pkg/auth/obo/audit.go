// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package obo

import (
	"errors"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

// AuditEventType is the AuditEvent.Type for an OBO exchange decision. The proxy
// middleware and the vMCP strategy both emit it.
const AuditEventType = "obo_token_exchange"

const (
	// oidClaim is the Entra claim that holds a user's object id. Unlike sub, it
	// is the same in every application, and it never changes for a user.
	oidClaim = "oid"

	// otherOAuthError is recorded for an OAuth error code that the exchanger
	// does not classify, so the audit event never holds a value the provider
	// chose.
	otherOAuthError = "other"
)

// auditedOAuthErrors are the OAuth error codes the Entra exchanger classifies.
// An exchange error carries one of them in OAuthError, or an arbitrary value
// that came from the provider's response.
var auditedOAuthErrors = map[string]struct{}{
	"interaction_required": {},
	"invalid_grant":        {},
	"invalid_client":       {},
	"unauthorized_client":  {},
}

// NewInteractionRequiredAuditEvent builds the audit event for an OBO exchange
// that Entra refused with a conditional-access or claims challenge. It names
// the denied user by the Entra object id (see auditSubjects) and records only
// bounded fields: the OAuth error code when the exchanger classifies it, the
// HTTP status, and whether a claims challenge was present. It never records
// the provider's error description, the user token, the client secret, an
// issued token, or the raw claims challenge.
//
// Shared by the proxy middleware and the vMCP strategy so both surfaces emit
// the same record shape. identity may be nil.
func NewInteractionRequiredAuditEvent(
	source audit.EventSource, component string, identity *auth.Identity, target string, err error,
) *audit.AuditEvent {
	event := audit.NewAuditEvent(AuditEventType, source, audit.OutcomeDenied, auditSubjects(identity), component).
		WithTarget(map[string]string{"audience": target})

	extra := map[string]any{"reason": "interaction_required"}
	var exErr *entra.ExchangeError
	if errors.As(err, &exErr) {
		extra["oauth_error"] = boundedOAuthError(exErr.OAuthError)
		extra["http_status"] = exErr.HTTPStatus
		extra["claims_challenge_present"] = exErr.Claims != ""
	}
	event.Metadata.Extra = extra
	return event
}

// boundedOAuthError returns code when the exchanger classifies it, and "other"
// otherwise.
func boundedOAuthError(code string) string {
	if _, ok := auditedOAuthErrors[code]; ok {
		return code
	}
	return otherOAuthError
}

// auditSubjects names the actor of an OBO audit event. It returns nil for a nil
// identity, and otherwise the principal kind "user" with:
//
//   - user_id, the user's Entra object id: the identity's oid claim, or, for a
//     token that ToolHive's own authorization server issued (it has no oid),
//     the value of its upstream_subject claim when that claim is keyed on oid;
//   - user, the display name the audit middleware uses.
//
// The sub claim is not recorded: Entra issues a different sub for each
// application, so it does not identify the user across them. An identity with
// no object id still gets an event, without a user_id.
func auditSubjects(identity *auth.Identity) map[string]string {
	if identity == nil {
		return nil
	}
	subjects := map[string]string{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser)}
	if oid := entraObjectID(identity); oid != "" {
		subjects[audit.SubjectKeyUserID] = oid
	}
	if name := displayName(identity); name != "" {
		subjects[audit.SubjectKeyUser] = name
	}
	return subjects
}

// entraObjectID returns the identity's Entra object id, or "" when it has none.
func entraObjectID(identity *auth.Identity) string {
	if oid, ok := identity.Claims[oidClaim].(string); ok && oid != "" {
		return oid
	}
	return upstreamObjectID(identity.Claims[claimnames.UpstreamSubjectKey])
}

// upstreamObjectID returns the value of an upstream_subject claim, which holds
// {iss, claim, value}, when it is keyed on the oid claim, and "" otherwise. It
// reads both the decoded JSON form and a string map, the two forms a claims
// map holds.
func upstreamObjectID(raw any) string {
	var claim, value string
	switch m := raw.(type) {
	case map[string]any:
		claim, _ = m["claim"].(string)
		value, _ = m["value"].(string)
	case map[string]string:
		claim, value = m["claim"], m["value"]
	}
	if claim != oidClaim {
		return ""
	}
	return value
}

// displayName returns the identity's name for the audit event, in the order the
// audit middleware uses: the name, the preferred username, then the email.
func displayName(identity *auth.Identity) string {
	if identity.Name != "" {
		return identity.Name
	}
	if username, ok := identity.Claims["preferred_username"].(string); ok && username != "" {
		return username
	}
	return identity.Email
}
