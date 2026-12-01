// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"context"

	"github.com/stacklok/toolhive/pkg/auth"
)

// ConnectRequest describes a tools/call that needs the caller's user to
// connect an upstream provider before the call can succeed.
type ConnectRequest struct {
	// Identity is the caller, as passed to CallTool. It may be nil for an
	// anonymous caller. An answerer must not log it.
	// Treat it as read-only. It is the same identity the request context and
	// the audit record use.
	Identity *auth.Identity

	// Provider is the upstream provider named by the credential read that
	// reported the missing connection.
	Provider string

	// BackendID is the backend the call was routed to.
	BackendID string

	// ToolName is the advertised name of the tool that was called.
	ToolName string
}

// ConnectAnswerer returns the URL elicitation answer for req, or nil to keep
// the plain "requires upstream authorization" result. An error is treated like
// a nil answer: the caller keeps the original result and logs the error at
// DEBUG.
//
// The core runs the answerer only for a tools/call that failed with an
// authorization-required error for a provider. It does not run for other
// errors, for composite tools, resources/read or prompts/get, nor when the
// error already carries a denial or a URL elicitation answer.
//
// A tool call made from a code-mode script (execute_tool_script) also reaches
// the answerer. The script receives only the answer's Error() text, with no
// URL and no fallback, so an answerer should not do expensive or stateful work
// per call.
//
// The answerer must be safe for concurrent use: it runs on every tools/call
// that needs a connect.
//
// The answer must not carry credentials in its URL: the URL is shown to the
// user and may be logged by the client.
type ConnectAnswerer func(ctx context.Context, req ConnectRequest) (*URLElicitationRequiredError, error)
