// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"log/slog"
	"maps"
	"runtime/debug"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/auth"
)

// ActorResolver maps the caller of an audited request to the toolhive-core
// audit Actor its events are written for, and reports false when there is
// none. Set it with WithActorResolver, which describes how the auditor uses
// it.
//
// The resolver reads the authenticated caller with auth.IdentityFromContext.
// The auditor attaches the identity it resolved to ctx before the call, so
// this holds when the audit middleware wraps the auth middleware.
//
// It runs once per audited event, on the request path, so it must be fast,
// must not block, and must be safe for concurrent use: workflow step events
// call it from parallel goroutines.
type ActorResolver func(ctx context.Context) (coreaudit.Actor, bool)

// ContextActorResolver is an ActorResolver that returns the Actor stored in
// the context with toolhive-core's audit.ContextWithActor. It suits an
// embedder whose authentication middleware stores the Actor and runs outside
// the audit middleware. When the audit middleware wraps the authentication
// middleware, as in the vMCP, an Actor stored inside it never reaches the
// auditor's context; map the identity to an Actor in a resolver instead.
func ContextActorResolver(ctx context.Context) (coreaudit.Actor, bool) {
	return coreaudit.ActorFromContext(ctx)
}

// WithActorResolver puts the auditor in builder mode. Without it the auditor
// is in identity mode and builds its events as it always has: subjects from
// the request's identity, user "anonymous" when there is none.
//
// In builder mode every event is built with toolhive-core's
// audit.EventBuilder and the resolver is the only actor source:
//
//   - The subjects hold the actor keys of the Actor the resolver returned and
//     no key derived from the identity. user, client_name and client_version
//     appear only when the Actor sets them. A subject enricher adds only keys
//     that are not actor keys.
//   - The event carries metadata.extra.schema_version, and the target an id:
//     the MCP resource id when there is one, otherwise the endpoint path, or
//     the step or workflow id of a workflow event. Every other target,
//     source and metadata.extra key the auditor writes in identity mode is
//     kept, except denial_reason.
//   - A request that a check inside the audit middleware refused and marked
//     on its mcp.AuthzDenialMarker is a refusal: one event with outcome
//     denied, the local source, and the marker's reason as
//     metadata.extra.reason. It is built for the resolved Actor, or for an
//     anonymous one when there is none. Any other response, a 401 or 403 a
//     backend returned among them, is recorded every time with the network
//     source.
//   - A JSON-RPC error inside a successful response has outcome failure and
//     reason application_error.
//   - A request with no authenticated identity whose outcome is error, such
//     as a 5xx, is built for an anonymous actor.
//   - Any other request with no actor writes no event. toolhive-core's
//     stacklok.audit.event.errors counter counts it with reason no_actor, and
//     nothing is logged per request: an unresolved actor is a defect of the
//     resolver, which the embedder's own tests should catch.
//
// An Actor that is not valid (the zero Actor, or a non-anonymous Actor with
// no user id) counts as no actor, and so does a panic in the resolver, which
// is recovered and logged at ERROR with a stack trace. The request is served
// either way. A nil resolver is ignored.
func WithActorResolver(resolver ActorResolver) Option {
	return func(o *options) {
		if resolver != nil {
			o.actorResolver = resolver
		}
	}
}

// WithRefusalLimiter makes an Auditor in builder mode write its refusals
// through limiter, toolhive-core's audit.RefusalLimiter, which bounds them: a
// caller refused again and again on one target within a minute produces one
// event and, when the minute ends, one summary of the rest, and anonymous
// refusals share one budget per minute. Without a limiter every refusal is
// written. Every other event, an anonymous error among them, is written
// directly to the auditor's logger, every time, so a flood of refusals
// cannot suppress it.
//
// The embedder owns the limiter: build one per process with the same logger
// as WithLogger, since the limiter writes refusals and summaries with its own
// logger, share it across every Auditor, and close it on shutdown, which
// writes the pending summaries. Closing the Auditor does not close it.
//
// NewAuditorWithTransport rejects a limiter without WithActorResolver, since
// an Auditor in identity mode writes no refusals. The WorkflowAuditor, whose
// events are never refusals, ignores it. A nil limiter is ignored.
func WithRefusalLimiter(limiter *coreaudit.RefusalLimiter) Option {
	return func(o *options) {
		if limiter != nil {
			o.refusalLimiter = limiter
		}
	}
}

// eventBuilder holds what an auditor in builder mode builds its events with.
type eventBuilder struct {
	builder  *coreaudit.EventBuilder
	resolver ActorResolver
}

// newEventBuilder returns the builder-mode state for an auditor whose events
// name component, or nil when no actor resolver is set (identity mode).
func newEventBuilder(component string, o options) *eventBuilder {
	if o.actorResolver == nil {
		return nil
	}
	var opts []coreaudit.BuilderOption
	if o.subjectEnricher != nil {
		opts = append(opts, coreaudit.WithSubjectEnricher(coreSubjectEnricher(o.subjectEnricher)))
	}
	return &eventBuilder{
		builder:  coreaudit.NewEventBuilder(component, opts...),
		resolver: o.actorResolver,
	}
}

// eventTypeContextKey carries the type of the event being built to the
// resolver's and the enricher's panic logs.
type eventTypeContextKey struct{}

// eventContext returns ctx with identity attached, as the resolver and the
// subject enricher read it, and with eventType for their panic logs. It
// derives the context directly rather than calling auth.WithIdentity, for the
// reason applySubjectEnricher gives.
func eventContext(ctx context.Context, identity *auth.Identity, eventType string) context.Context {
	if identity != nil {
		ctx = context.WithValue(ctx, auth.IdentityContextKey{}, identity)
	}
	return context.WithValue(ctx, eventTypeContextKey{}, eventType)
}

// eventTypeFromContext returns the event type eventContext stored in ctx.
func eventTypeFromContext(ctx context.Context) string {
	eventType, _ := ctx.Value(eventTypeContextKey{}).(string)
	return eventType
}

// actor returns the Actor the resolver maps ctx's caller to, and whether it
// is a valid one. A panic in the resolver is recovered and logged, and counts
// as no actor.
func (b *eventBuilder) actor(ctx context.Context) (actor coreaudit.Actor, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "audit actor resolver panicked; event has no actor",
				"event_type", eventTypeFromContext(ctx), "panic", r, "stack", string(debug.Stack()))
			actor, ok = coreaudit.Actor{}, false
		}
	}()
	actor, ok = b.resolver(ctx)
	if !ok {
		return coreaudit.Actor{}, false
	}
	// ActorFromContext applies toolhive-core's validity rule, which the
	// Actor type does not export on its own.
	if _, valid := coreaudit.ActorFromContext(coreaudit.ContextWithActor(context.Background(), actor)); !valid {
		return coreaudit.Actor{}, false
	}
	return actor, true
}

// newEvent builds event, which the auditor assembled by identity mode's rules
// without subjects, for actor, and returns the events to log. targetID is the
// target's id. A zero actor makes the builder refuse the event with no_actor,
// which it counts.
func (b *eventBuilder) newEvent(
	ctx context.Context, event *AuditEvent, targetID string, actor coreaudit.Actor,
) ([]*AuditEvent, error) {
	outcome := event.Outcome
	opts := builderEventOptions(event, actor)
	// The closed outcome set has no application_error: a JSON-RPC error
	// inside a successful response is a failure with that reason.
	if outcome == OutcomeApplicationError {
		outcome = OutcomeFailure
		opts = append(opts, coreaudit.WithReason(OutcomeApplicationError))
	}
	return b.builder.NewEvent(ctx, event.Type, builderTarget(event.Target, targetID), outcome, opts...)
}

// newRefusal builds event as a refusal for actor, with reason as its reason
// when it is a valid reason token.
func (b *eventBuilder) newRefusal(
	ctx context.Context, event *AuditEvent, targetID string, actor coreaudit.Actor, reason string,
) ([]*AuditEvent, error) {
	opts := builderEventOptions(event, actor)
	if coreaudit.IsValidReason(reason) {
		opts = append(opts, coreaudit.WithReason(reason))
	}
	return b.builder.NewRefusal(ctx, event.Type, builderTarget(event.Target, targetID), opts...)
}

// builderEventOptions returns the options that carry what identity mode put
// on event: its source, metadata.extra keys, delegation chain and payload.
func builderEventOptions(event *AuditEvent, actor coreaudit.Actor) []coreaudit.EventOption {
	opts := []coreaudit.EventOption{
		coreaudit.WithActor(actor),
		coreaudit.WithSource(event.Source),
		coreaudit.WithExtra(builderExtra(event.Metadata.Extra)),
	}
	if event.DelegationChain != nil {
		opts = append(opts, coreaudit.WithDelegation(event.DelegationChain))
	}
	if event.Data != nil {
		opts = append(opts, coreaudit.WithPayload(*event.Data))
	}
	return opts
}

// builderExtra returns the metadata.extra keys identity mode wrote, less
// denial_reason, which builder mode records as the reason, and request_id,
// which the builder writes itself from the context.
func builderExtra(extra map[string]any) map[string]any {
	out := maps.Clone(extra)
	delete(out, MetadataExtraKeyDenialReason)
	delete(out, MetadataExtraKeyRequestID)
	return out
}

// builderTarget returns the builder's target for an identity-mode target
// map: its type and name, the given id, and every other key as an extra key.
func builderTarget(target map[string]string, id string) coreaudit.Target {
	extra := maps.Clone(target)
	delete(extra, TargetKeyType)
	delete(extra, TargetKeyName)
	return coreaudit.Target{
		Type:  target[TargetKeyType],
		ID:    id,
		Name:  target[TargetKeyName],
		Extra: extra,
	}
}

// coreSubjectEnricher adapts enricher for the builder. Like
// applySubjectEnricher, it drops empty keys and values, and recovers and logs
// a panic, so the event is still written without the enricher's subjects.
// The builder itself drops every actor key the enricher returns.
func coreSubjectEnricher(enricher SubjectEnricher) coreaudit.SubjectEnricher {
	return func(ctx context.Context) (subjects map[string]string) {
		defer func() {
			if r := recover(); r != nil {
				slog.ErrorContext(ctx, "audit subject enricher panicked; extra subjects dropped",
					"event_type", eventTypeFromContext(ctx), "panic", r, "stack", string(debug.Stack()))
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
}
