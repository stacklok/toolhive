// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"maps"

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
// is in identity mode: subjects come from the request's identity, with user
// "anonymous" when there is none.
//
// In builder mode every event is built with toolhive-core's
// audit.EventBuilder and passes its conformance checks. The resolver is the
// only actor source: the subjects hold only the actor keys of the Actor it
// returns, and an Actor the context carries is ignored unless the resolver
// returns it. A request that a check inside the audit middleware marked on
// its mcp.AuthzDenialMarker is written as a refusal, for the resolved Actor or
// an anonymous one. A request with no authenticated identity whose outcome is
// error is written for an anonymous Actor. Any other request with no valid
// Actor writes no event; toolhive-core's stacklok.audit.event.errors counter
// counts it with reason no_actor.
//
// An Actor that is not valid (the zero Actor, or a non-anonymous Actor with
// no user id) counts as no actor, and so does a panic in the resolver, which
// is recovered: the first is logged at ERROR with a stack trace and later ones
// at DEBUG, so a resolver that panics on every request cannot flood the
// operator log. An anonymous Actor is valid but fits only a denied or error
// event: for any other outcome the builder writes nothing and counts it with
// reason anonymous_invalid_outcome, so a resolver should report no actor
// rather than return one for a caller it cannot name. The request is served
// either way. A nil resolver is ignored.
//
// docs/middleware.md ("Builder mode") describes the event shape in full.
func WithActorResolver(resolver ActorResolver) Option {
	return func(o *options) {
		if resolver != nil {
			o.actorResolver = resolver
		}
	}
}

// WithRefusalLimiter makes an Auditor in builder mode write its refusals
// through limiter, toolhive-core's audit.RefusalLimiter, which bounds them.
// An authenticated refusal is keyed by its actor, event type, reason and
// target, whose id is the MCP resource id or the endpoint path: the first one
// for a key in a minute is written, and when the minute ends one summary
// counts the rest. A caller refused on many targets therefore gets an event
// per target, and while the limiter holds windows for its maximum number of
// keys (audit.MaxRefusalKeys), refusals for new keys are written unbounded.
// Anonymous refusals share one budget per minute; past it they are counted in
// one overflow summary event. Without a limiter every refusal is written.
// Every other event, an anonymous error among them, is written directly to
// the auditor's logger, every time, so a flood of refusals cannot suppress
// it.
//
// The embedder owns the limiter: build one per process with the same logger
// as WithLogger (the limiter writes refusals and summaries with its own
// logger), with the auditor's component name (Config.Component, or
// "toolhive-api" when it is empty) and the default source name, the host
// name, which the auditor's events use too; share it across every Auditor;
// and close it on shutdown, which writes the pending summaries. Closing the
// Auditor does not close it.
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
	// resolverPanics bounds the log of resolver panics.
	resolverPanics *panicLog
}

// newEventBuilder returns the builder-mode state for an auditor whose events
// name component, or nil when no actor resolver is set (identity mode).
func newEventBuilder(component string, o options) *eventBuilder {
	if o.actorResolver == nil {
		return nil
	}
	var opts []coreaudit.BuilderOption
	if o.subjectEnricher != nil {
		opts = append(opts, coreaudit.WithSubjectEnricher(coreSubjectEnricher(o.subjectEnricher, newBoundedPanicLog())))
	}
	return &eventBuilder{
		builder:        coreaudit.NewEventBuilder(component, opts...),
		resolver:       o.actorResolver,
		resolverPanics: newBoundedPanicLog(),
	}
}

// eventTypeContextKey carries the type of the event being built to the
// resolver's and the enricher's panic logs.
type eventTypeContextKey struct{}

// eventContext returns ctx with identity attached, as the resolver and the
// subject enricher read it (see withEnricherIdentity), and with eventType for
// their panic logs.
func eventContext(ctx context.Context, identity *auth.Identity, eventType string) context.Context {
	return context.WithValue(withEnricherIdentity(ctx, identity), eventTypeContextKey{}, eventType)
}

// eventTypeFromContext returns the event type eventContext stored in ctx.
func eventTypeFromContext(ctx context.Context) string {
	eventType, _ := ctx.Value(eventTypeContextKey{}).(string)
	return eventType
}

// actor returns the Actor the resolver maps ctx's caller to, and whether it
// is a valid one. A panic in the resolver is recovered and logged, bounded by
// resolverPanics, and counts as no actor.
func (b *eventBuilder) actor(ctx context.Context) (actor coreaudit.Actor, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			b.resolverPanics.log(ctx, "audit actor resolver panicked; event has no actor", eventTypeFromContext(ctx), r)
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

// coreSubjectEnricher adapts enricher for the builder, through callEnricher,
// with its panic log bounded by panics. The builder itself drops every actor
// key the enricher returns.
func coreSubjectEnricher(enricher SubjectEnricher, panics *panicLog) coreaudit.SubjectEnricher {
	return func(ctx context.Context) map[string]string {
		return callEnricher(ctx, enricher, eventTypeFromContext(ctx), panics)
	}
}
