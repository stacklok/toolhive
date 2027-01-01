// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"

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

// mergeAdditionalSubjects adds configured and embedder-supplied subjects to
// an identity-mode event, leaving its reserved keys to the auditor.
func mergeAdditionalSubjects(
	ctx context.Context,
	enricher SubjectEnricher,
	claimNames []string,
	identity *auth.Identity,
	eventType string,
	subjects map[string]string,
) {
	if enricher == nil && len(claimNames) == 0 {
		return
	}
	for key, value := range additionalSubjects(withEnricherIdentity(ctx, identity), enricher, claimNames, eventType, nil) {
		if _, reserved := reservedSubjectKeys[key]; reserved {
			continue
		}
		subjects[key] = value
	}
}

// additionalSubjects preserves the embedder's nonempty values, then fills in
// selected claims from the authenticated identity. Both audit modes apply
// their reserved-key rules to the result.
func additionalSubjects(
	ctx context.Context, enricher SubjectEnricher, claimNames []string, eventType string, panics *panicLog,
) map[string]string {
	var subjects map[string]string
	if enricher != nil {
		subjects = callEnricher(ctx, enricher, eventType, panics)
	}
	if len(claimNames) == 0 {
		return subjects
	}
	identity, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return subjects
	}
	if subjects == nil {
		subjects = make(map[string]string)
	}
	for _, name := range claimNames {
		if value, ok := identity.Claims[name].(string); ok && name != "" && value != "" && subjects[name] == "" {
			subjects[name] = value
		}
	}
	return subjects
}

// withEnricherIdentity returns ctx with identity attached for the subject
// enricher and the actor resolver, or ctx unchanged when identity is nil. The
// HTTP auditor may have found the identity through an auth.IdentityHolder that
// auth.IdentityFromContext does not read. The attach derives the context
// directly rather than calling auth.WithIdentity, which would also write any
// IdentityHolder in ctx; workflow step events run from parallel goroutines
// that share the request context, so that write would race.
func withEnricherIdentity(ctx context.Context, identity *auth.Identity) context.Context {
	if identity == nil {
		return ctx
	}
	return context.WithValue(ctx, auth.IdentityContextKey{}, identity)
}

// callEnricher runs enricher on ctx and returns its subjects with empty keys
// and values dropped. A panic is recovered and logged through panics with
// eventType and a stack trace (the enricher is embedder code, so the stack is
// how an operator finds the failing line), and no subjects are returned: an
// embedder bug must not crash a workflow step goroutine, which has no
// net/http recovery, or drop the audit event. A nil panics logs every panic at
// ERROR.
func callEnricher(
	ctx context.Context, enricher SubjectEnricher, eventType string, panics *panicLog,
) (subjects map[string]string) {
	defer func() {
		if r := recover(); r != nil {
			panics.log(ctx, "audit subject enricher panicked; extra subjects dropped", eventType, r)
			subjects = nil
		}
	}()
	subjects = make(map[string]string)
	for key, value := range enricher(ctx) {
		if key != "" && value != "" {
			subjects[key] = value
		}
	}
	return subjects
}

// maxPanicValueBytes caps the panic value a panic log records, which can
// carry text derived from the caller's claims.
const maxPanicValueBytes = 256

// panicLog logs panics recovered from an embedder callback. A bounded log
// writes the first at ERROR with a stack trace and every later one at DEBUG
// without one: in builder mode the callback runs for every request,
// unauthenticated ones included, so a callback that always panics would
// otherwise write a multi-kilobyte ERROR line per request. A nil *panicLog
// logs every panic at ERROR with a stack trace, as identity mode always has.
type panicLog struct {
	logged atomic.Bool
}

// newBoundedPanicLog returns a bounded panicLog.
func newBoundedPanicLog() *panicLog {
	return &panicLog{}
}

// log records the panic value r, recovered while building an event of
// eventType, under msg.
func (p *panicLog) log(ctx context.Context, msg, eventType string, r any) {
	value := fmt.Sprint(r)
	if len(value) > maxPanicValueBytes {
		value = value[:maxPanicValueBytes]
	}
	if p != nil && p.logged.Swap(true) {
		slog.DebugContext(ctx, msg, "event_type", eventType, "panic", value)
		return
	}
	slog.ErrorContext(ctx, msg, "event_type", eventType, "panic", value, "stack", string(debug.Stack()))
}
