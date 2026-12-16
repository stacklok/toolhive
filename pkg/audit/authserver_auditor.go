// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
)

// AuthServerAuditor is the embedded authorization server's token auditor.
var _ authaudit.TokenAuditor = (*AuthServerAuditor)(nil)

// AuthServerAuditor writes the audit events of ToolHive's embedded
// authorization server. Unlike the Auditor it is not HTTP middleware: the
// server's handlers call it, because only they know the grant, the client and
// the session an event describes. Each call names the event's actor, so the
// auditor needs no actor resolver.
//
// Every event is built with toolhive-core's audit.EventBuilder. An event for
// an anonymous actor, and every refusal, is written through a
// toolhive-core audit.RefusalLimiter, which bounds them: anonymous events
// share one budget per minute per limiter, so a flood of refused requests
// cannot flood the audit log, and past the budget they are only counted in an
// overflow summary. Other events go to the auditor's logger every time.
//
// Events record identifiers only: never a token, an authorization code, a
// PKCE verifier or a client secret. A success event, and an error event for a
// user actor, record the address of the connection the request arrived on
// (RemoteAddr). Refusals and every event for an anonymous actor go through the
// limiter, which gives them its local source. Every event carries
// the request id the request context holds (toolhive-core's
// audit.ContextWithRequestID) as metadata.extra.request_id.
//
// A nil *AuthServerAuditor is valid and writes nothing. Its methods are safe
// for concurrent use.
type AuthServerAuditor struct {
	config *Config
	logger *slog.Logger
	// logWriter is the writer the auditor opened, if any, released on Close.
	logWriter io.Writer
	builder   *coreaudit.EventBuilder
	limiter   *coreaudit.RefusalLimiter
	// ownsLimiter reports whether the auditor built limiter itself, in which
	// case Close closes it.
	ownsLimiter bool

	closeOnce sync.Once
	closeErr  error
}

// NewAuthServerAuditor returns an auditor for the embedded authorization
// server, configured by config, or by DefaultConfig when config is nil. It
// returns an error when config fails Config.Validate, which it runs on a copy
// so the caller's config is not modified. config.EventTypes and
// config.ExcludeEventTypes filter its events, and config.Component names
// them, ComponentAuthServer when empty.
//
// It accepts two options. WithLogger sends every event to the caller's logger
// instead of stdout or config.LogFile; with it a config that sets LogFile is
// rejected. WithRefusalLimiter writes refusals and anonymous events through
// the caller's limiter, which the caller owns and closes. Without it the
// auditor builds its own limiter on its logger, with its component and the
// default source name, and closes it on Close: build one auditor per process
// and keep it across rebuilds of the auth server, so the process has one
// anonymous budget. WithActorResolver and WithSubjectEnricher do not apply,
// since each call names its actor, and are rejected.
func NewAuthServerAuditor(config *Config, opts ...Option) (*AuthServerAuditor, error) {
	cfg := func() Config {
		if config == nil {
			return *DefaultConfig()
		}
		return *config
	}()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid audit config: %w", err)
	}

	o := buildOptions(opts)
	if o.actorResolver != nil {
		return nil, errors.New("WithActorResolver does not apply to the auth server auditor: each call names its actor")
	}
	if o.subjectEnricher != nil {
		return nil, errors.New("WithSubjectEnricher does not apply to the auth server auditor")
	}

	logger, logWriter, err := auditLoggerFor(&cfg, o.logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create audit logger: %w", err)
	}

	component := cmp.Or(cfg.Component, ComponentAuthServer)
	limiter, ownsLimiter := o.refusalLimiter, false
	if limiter == nil {
		limiter, ownsLimiter = coreaudit.NewRefusalLimiter(logger, component), true
	}
	return &AuthServerAuditor{
		config:      &cfg,
		logger:      logger,
		logWriter:   logWriter,
		builder:     coreaudit.NewEventBuilder(component),
		limiter:     limiter,
		ownsLimiter: ownsLimiter,
	}, nil
}

// Close closes the refusal limiter the auditor built, which writes its
// pending summaries, and then releases the log writer it opened. It closes
// neither a limiter from WithRefusalLimiter nor a logger from WithLogger.
// Close is idempotent, and a nil auditor's Close does nothing.
func (a *AuthServerAuditor) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() {
		var errs []error
		if a.ownsLimiter {
			errs = append(errs, a.limiter.Close())
		}
		errs = append(errs, closeLogWriter(a.logWriter))
		a.closeErr = errors.Join(errs...)
	})
	return a.closeErr
}

// TokenIssued writes eventType with outcome success for the access token the
// token request r issued to actor. tokenID is the token's jti claim, and
// details are written as the target's extra keys; they must hold identifiers
// only, never a token or a secret.
func (a *AuthServerAuditor) TokenIssued(
	r *http.Request, eventType string, actor coreaudit.Actor, tokenID string, details map[string]string,
) {
	a.log(r, eventType, OutcomeSuccess, actor, coreaudit.Target{
		Type:  targetTypeAccessToken,
		ID:    tokenID,
		Extra: details,
	}, "")
}

// TokenRefused writes eventType as a refusal of the token request r by actor,
// with reason, such as an OAuth error code, when it is a valid reason token.
// For a request the server could not tie to a user, actor is anonymous, and
// any client id it names is the client's claim.
func (a *AuthServerAuditor) TokenRefused(r *http.Request, eventType string, actor coreaudit.Actor, reason string) {
	a.log(r, eventType, OutcomeDenied, actor, coreaudit.Target{Type: targetTypeTokenEndpoint}, reason)
}

// TokenFailed writes eventType with outcome error for the token request r,
// which the server failed to serve, with reason when it is a valid reason
// token.
func (a *AuthServerAuditor) TokenFailed(r *http.Request, eventType string, actor coreaudit.Actor, reason string) {
	a.log(r, eventType, OutcomeError, actor, coreaudit.Target{Type: targetTypeTokenEndpoint}, reason)
}

// log builds and writes one event. A denied outcome is built as a refusal.
// Refusals and anonymous events go through the limiter; the rest go to the
// logger. An event that cannot be built is logged at WARN and not written:
// every input that could make the build fail comes from the server, not from
// the caller, so this cannot be driven at request rate. Nothing here can
// change the response the request gets.
func (a *AuthServerAuditor) log(
	r *http.Request, eventType, outcome string, actor coreaudit.Actor, target coreaudit.Target, reason string,
) {
	if a == nil || !a.config.ShouldAuditEvent(eventType) {
		return
	}
	ctx := r.Context()
	opts := []coreaudit.EventOption{
		coreaudit.WithActor(actor),
		coreaudit.WithSource(networkSource(r)),
	}
	if coreaudit.IsValidReason(reason) {
		opts = append(opts, coreaudit.WithReason(reason))
	}

	refusal := outcome == OutcomeDenied
	events, err := func() ([]*AuditEvent, error) {
		if refusal {
			return a.builder.NewRefusal(ctx, eventType, target, opts...)
		}
		return a.builder.NewEvent(ctx, eventType, target, outcome, opts...)
	}()
	if err != nil {
		slog.Warn("failed to build auth server audit event",
			"event_type", eventType,
			"outcome", outcome,
			"error", err,
		)
		return
	}
	if refusal || actor.Kind() == coreaudit.PrincipalKindAnonymous {
		a.limiter.LogEvents(ctx, events)
		return
	}
	coreaudit.LogEvents(ctx, a.logger, events)
}
