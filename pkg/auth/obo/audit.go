// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package obo

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

// AuditEventType is the AuditEvent.Type for an OBO exchange decision. The proxy
// middleware and the vMCP strategy both emit it.
const AuditEventType = audit.EventTypeOBOTokenExchange

const (
	// oidClaim is the Entra claim that holds a user's object id. Unlike sub, it
	// is the same in every application, and it never changes for a user.
	oidClaim = "oid"

	// objectIDLen is the length of an object id in its canonical hyphenated form.
	objectIDLen = 36

	// maxDisplayNameLen bounds the display name an event records, in characters.
	maxDisplayNameLen = 256

	// maxIssuerLen bounds the issuer an event records, in characters.
	maxIssuerLen = 256

	// issClaim is the claim that holds the issuer of a token.
	issClaim = "iss"

	// tidClaim is the Entra claim that holds the tenant id of a token.
	tidClaim = "tid"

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

// OpenAudit resolves where the OBO audit event is written, for the proxy
// middleware and for an embedder that builds the vMCP OBO strategy. The event is
// written when cfg is non-nil and its event filter (EventTypes,
// ExcludeEventTypes) lets AuditEventType through, to the destination the audit
// middleware writes its events to: cfg.LogFile, or stdout when it is empty. It
// returns the logger for the event, the closer that releases the log file, and
// whether the event is written. The closer is nil unless OpenAudit opened a log
// file, so a caller can always close a non-nil closer and never closes stdout.
// cfg is validated first, so an invalid configuration opens no file. A nil cfg,
// or a filter that excludes the event, is not an error: it returns a nil
// logger, a nil closer and false.
func OpenAudit(cfg *audit.Config) (*slog.Logger, io.Closer, bool, error) {
	if cfg == nil {
		return nil, nil, false, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, nil, false, fmt.Errorf("invalid audit configuration: %w", err)
	}
	if !cfg.ShouldAuditEvent(AuditEventType) {
		return nil, nil, false, nil
	}
	writer, err := cfg.GetLogWriter()
	if err != nil {
		return nil, nil, false, fmt.Errorf("open audit log: %w", err)
	}
	var closer io.Closer
	if cfg.LogFile != "" {
		closer, _ = writer.(io.Closer)
	}
	return audit.NewAuditLogger(writer), closer, true, nil
}

// AuditEventOption configures NewInteractionRequiredAuditEvent.
type AuditEventOption func(*auditEventOptions)

type auditEventOptions struct {
	expectedIssuer string
}

// WithExpectedIssuer names the issuer of the Entra tenant the exchange runs
// against (see entra.IssuerFromTokenURL). The event builds its issuer from it,
// and uses it to accept an upstream_subject claim: a token that ToolHive's own
// authorization server issued names its user through that claim, and the event
// uses the claim for user_id only when its iss is this issuer. Without the
// option no upstream_subject claim is used and the event records no issuer.
func WithExpectedIssuer(issuer string) AuditEventOption {
	return func(o *auditEventOptions) { o.expectedIssuer = issuer }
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
	opts ...AuditEventOption,
) *audit.AuditEvent {
	var options auditEventOptions
	for _, opt := range opts {
		opt(&options)
	}
	event := audit.NewAuditEvent(
		AuditEventType, source, audit.OutcomeDenied, auditSubjects(identity, options.expectedIssuer), component).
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
//     the value of its upstream_subject claim when that claim is keyed on oid
//     and issued by expectedIssuer. An object id is a GUID, recorded in lower
//     case, so any other value is not recorded;
//   - issuer, the one canonical v2.0 issuer of the tenant the object id belongs
//     to (see entra.IssuerForTenant), recorded only with a user_id: for an oid
//     claim, expectedIssuer's authority with the tenant of the token's tid
//     claim; for an upstream_subject claim, expectedIssuer. An object id is
//     unique only within its tenant, so the issuer and user_id together identify
//     the user, and the issuer is built rather than copied from the token's iss,
//     which differs between token versions (a v1 token's names sts.windows.net).
//     Without an expectedIssuer, or for a token without a valid tid, there is no
//     issuer. A recorded issuer is cut to maxIssuerLen characters;
//   - user, the display name the audit middleware uses, cut to
//     maxDisplayNameLen characters.
//
// The sub claim is not recorded: Entra issues a different sub for each
// application, so it does not identify the user across them. An identity with
// no object id still gets an event, without a user_id or issuer.
func auditSubjects(identity *auth.Identity, expectedIssuer string) map[string]string {
	if identity == nil {
		return nil
	}
	subjects := map[string]string{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser)}
	if oid, issuer := entraObjectID(identity, expectedIssuer); oid != "" {
		subjects[audit.SubjectKeyUserID] = oid
		if issuer != "" {
			subjects[coreaudit.SubjectKeyIssuer] = truncate(issuer, maxIssuerLen)
		}
	}
	if name := displayName(identity); name != "" {
		subjects[audit.SubjectKeyUser] = truncate(name, maxDisplayNameLen)
	}
	return subjects
}

// entraObjectID returns the identity's Entra object id and the canonical issuer
// of its tenant (see auditSubjects), or "" for both when the identity has no
// object id or the value is not a GUID. An oid claim takes precedence over
// upstream_subject. The issuer is "" when it cannot be built.
func entraObjectID(identity *auth.Identity, expectedIssuer string) (oid, issuer string) {
	if claim, ok := identity.Claims[oidClaim].(string); ok && claim != "" {
		if oid = validObjectID(claim); oid == "" {
			return "", ""
		}
		tid, _ := identity.Claims[tidClaim].(string)
		if tid == "" {
			return oid, ""
		}
		return oid, entra.IssuerForTenant(expectedIssuer, tid)
	}
	if oid = validObjectID(upstreamObjectID(identity.Claims[claimnames.UpstreamSubjectKey], expectedIssuer)); oid == "" {
		return "", ""
	}
	return oid, entra.IssuerForTenant(expectedIssuer, "")
}

// validObjectID returns value in lower case when it is a GUID in its canonical
// hyphenated form, and "" otherwise, so the event never records an unbounded or
// malformed identifier, and one user is always recorded the same way.
func validObjectID(value string) string {
	if len(value) != objectIDLen {
		return ""
	}
	id, err := uuid.Parse(value)
	if err != nil {
		return ""
	}
	return id.String()
}

// upstreamObjectID returns the value of an upstream_subject claim, which holds
// {iss, claim, value}, when it is keyed on the oid claim and issued by
// expectedIssuer, and "" otherwise (including when expectedIssuer is empty). It
// reads both the decoded JSON form and a string map, the two forms a claims map
// holds. Issuers are compared without a trailing slash and without regard to
// case.
func upstreamObjectID(raw any, expectedIssuer string) string {
	var iss, claim, value string
	switch m := raw.(type) {
	case map[string]any:
		iss, _ = m[issClaim].(string)
		claim, _ = m["claim"].(string)
		value, _ = m["value"].(string)
	case map[string]string:
		iss, claim, value = m[issClaim], m["claim"], m["value"]
	}
	if claim != oidClaim || !sameIssuer(iss, expectedIssuer) {
		return ""
	}
	return value
}

// sameIssuer reports whether two issuer URLs are the same issuer, and false when
// either is empty.
func sameIssuer(a, b string) bool {
	a, b = strings.TrimRight(a, "/"), strings.TrimRight(b, "/")
	return a != "" && strings.EqualFold(a, b)
}

// displayName returns the identity's name for the audit event: the name, the
// preferred username, then the email. Unlike the audit middleware, it does not
// fall back to the subject: user_id here is the Entra object id, and the sub
// claim is not recorded because Entra issues a different sub per application.
func displayName(identity *auth.Identity) string {
	if identity.Name != "" {
		return identity.Name
	}
	if username, ok := identity.Claims["preferred_username"].(string); ok && username != "" {
		return username
	}
	return identity.Email
}

// truncate cuts s to at most limit characters. It stops scanning at the limit,
// so the cost does not grow with the length of s.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	count := 0
	for i := range s {
		if count == limit {
			return s[:i]
		}
		count++
	}
	return s
}
