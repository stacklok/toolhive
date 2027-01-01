// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"io"
	"log/slog"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// Option configures an Auditor or a WorkflowAuditor.
type Option func(*options)

// options holds the settings both auditor constructors accept.
type options struct {
	subjectEnricher SubjectEnricher
	logger          *slog.Logger
	actorResolver   coreaudit.ActorResolver
	refusalLimiter  *coreaudit.RefusalLimiter

	credentialPassthroughHeaders []string
}

// WithLogger makes the auditor write every event it logs to logger, at
// LevelAudit, instead of building its own logger. It lets a program that
// embeds ToolHive route ToolHive's audit events through its own audit handler,
// such as one built with toolhive-core's audit.HandlerMiddleware, which then
// decides where they are written and how they are marked. A nil logger is
// ignored.
//
// With a logger the auditor opens no log writer, so Close releases nothing, and
// a Config that sets LogFile is rejected: the logger decides where events go.
//
// It applies to the Auditor, the WorkflowAuditor and the AuthServerAuditor
// only. Events logged through
// a logger from NewAuditLogger, such as the OBO token-exchange events, do not
// reach it.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) {
		if logger != nil {
			o.logger = logger
		}
	}
}

// WithCredentialPassthroughHeaders names the credential headers the proxy
// forwards verbatim to backends. Each event of a request that carries one records
// its name under MetadataExtraKeyCredentialPassthrough, never its value. It
// applies to the Auditor only.
func WithCredentialPassthroughHeaders(names []string) Option {
	return func(o *options) {
		o.credentialPassthroughHeaders = names
	}
}

// buildOptions applies opts to a zero options value.
func buildOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// auditLoggerFor returns the logger an auditor writes its events to, and the
// log writer the auditor owns and must release on Close, if any.
//
// With a caller's logger it returns that logger and no writer, and fails when
// config also sets LogFile, before any file is opened. Otherwise it opens the
// configured log writer (stdout, or LogFile) and returns a logger built on
// toolhive-core's audit.HandlerMiddleware, so every line carries level AUDIT and
// logger=audit.
func auditLoggerFor(config *Config, logger *slog.Logger) (*slog.Logger, io.Writer, error) {
	if logger != nil {
		if config != nil && config.LogFile != "" {
			return nil, nil, fmt.Errorf(
				"audit config sets logFile %q and WithLogger supplies a logger; set only one", config.LogFile)
		}
		return logger, nil, nil
	}

	logWriter, err := config.GetLogWriter()
	if err != nil {
		return nil, nil, err
	}
	return newHandlerAuditLogger(logWriter), logWriter, nil
}

// newHandlerAuditLogger returns a logger that writes LevelAudit records to w
// through toolhive-core's audit.HandlerMiddleware: one JSON line per record,
// with level AUDIT and logger=audit. The auditors log nothing below LevelAudit,
// so the wrapped handler discards everything.
func newHandlerAuditLogger(w io.Writer) *slog.Logger {
	return slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(w))(slog.DiscardHandler))
}
