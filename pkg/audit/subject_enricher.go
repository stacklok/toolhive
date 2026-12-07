// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"log/slog"
	"runtime/debug"

	"github.com/stacklok/toolhive/pkg/auth"
)

// SubjectEnricher returns extra audit subjects for a request.
//
// An embedder sets it from Go (see WithSubjectEnricher); it is never read from
// the serialized Config. It lets an embedder record caller attributes only it
// knows how to derive, such as the OAuth client id (whose claim differs by
// IdP) or whether the caller is a workload identity.
//
// The enricher reads the authenticated caller with auth.IdentityFromContext(ctx),
// which returns false when the request carries no identity. The auditor
// attaches the identity it resolved to ctx before calling the enricher, so
// this holds even when the audit middleware wraps the auth middleware. The
// signature takes only the context so the type does not depend on pkg/auth.
//
// Returned keys are added to the event's subjects; empty values are dropped,
// and the keys the auditor itself writes (user, user_id, client_name,
// client_version) are reserved and never taken from the enricher. A nil or
// empty map adds nothing. In builder mode (see WithActorResolver) every actor
// key of toolhive-core's audit contract is reserved, which also takes in
// principal_kind, issuer, client_id and token_fingerprint.
//
// The enricher runs once per audited event, on the request path, so it must be
// fast, must not block, and must be safe for concurrent use. Workflow step
// events call it from parallel goroutines. A panic in the enricher is
// recovered and logged; the event is still written, without the enricher's
// subjects.
type SubjectEnricher func(ctx context.Context) map[string]string

// WithSubjectEnricher sets the enricher whose subjects are added to every
// audit event. A nil enricher is ignored.
func WithSubjectEnricher(enricher SubjectEnricher) Option {
	return func(o *options) {
		o.subjectEnricher = enricher
	}
}

// reservedSubjectKeys are the subject keys the auditor itself writes. An
// enricher can neither overwrite nor supply them.
var reservedSubjectKeys = map[string]struct{}{
	SubjectKeyUser:          {},
	SubjectKeyUserID:        {},
	SubjectKeyClientName:    {},
	SubjectKeyClientVersion: {},
}

// applySubjectEnricher adds the enricher's subjects to subjects, skipping
// reserved keys and empty values. It is a no-op when enricher is nil.
//
// identity is the caller the auditor resolved, or nil. When set, it is
// attached to the enricher's context, because the HTTP auditor may have found
// it through an auth.IdentityHolder that auth.IdentityFromContext does not
// read. The attach derives the context directly rather than calling
// auth.WithIdentity, which would also write any IdentityHolder in ctx; workflow
// step events run here from parallel goroutines that share the request
// context, so that write would race.
//
// eventType names the event being built, for the panic log.
//
// A panic in the enricher is recovered and logged with eventType and a stack
// trace (the enricher is embedder code, so the stack is how an operator finds
// the failing line), and no enricher subjects are added: an embedder bug must not crash a workflow step goroutine (which
// has no net/http recovery) or drop the audit event. The panic happens in the
// enricher call, before any key is merged, so subjects is never half-updated.
func applySubjectEnricher(
	ctx context.Context,
	enricher SubjectEnricher,
	identity *auth.Identity,
	eventType string,
	subjects map[string]string,
) {
	if enricher == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "audit subject enricher panicked; extra subjects dropped",
				"event_type", eventType, "panic", r, "stack", string(debug.Stack()))
		}
	}()
	if identity != nil {
		ctx = context.WithValue(ctx, auth.IdentityContextKey{}, identity)
	}
	for key, value := range enricher(ctx) {
		if key == "" || value == "" {
			continue
		}
		if _, reserved := reservedSubjectKeys[key]; reserved {
			continue
		}
		subjects[key] = value
	}
}
