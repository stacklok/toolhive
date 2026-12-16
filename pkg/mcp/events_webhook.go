// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"net/http"

	"golang.org/x/exp/jsonrpc2"
)

// CodeEventsForbidden is the JSON-RPC error code the MCP Events extension
// defines for a request the server refuses (Forbidden).
const CodeEventsForbidden int64 = -32024

// IsEventsWebhookMethod reports whether method creates or removes an MCP
// Events webhook subscription.
func IsEventsWebhookMethod(method string) bool {
	return method == "events/subscribe" || method == "events/unsubscribe"
}

// EventsWebhookRefusal returns the response that refuses an events/subscribe
// or events/unsubscribe request with id on a workload whose MCP server cannot
// see the caller. The Events extension keys a webhook subscription by the
// caller's identity, and requires a server to refuse both methods without one:
// otherwise every caller shares, and can remove or re-key, every other
// caller's subscriptions. Polling and push streams are unaffected, because
// they end with the request that opened them.
func EventsWebhookRefusal(id jsonrpc2.ID) *jsonrpc2.Response {
	return &jsonrpc2.Response{ID: id, Error: jsonrpc2.NewError(CodeEventsForbidden,
		"Forbidden: webhook delivery is not available on this workload because the MCP server "+
			"cannot see the caller's identity")}
}

// WriteEventsWebhookRefusal writes EventsWebhookRefusal as the HTTP response.
// A request is answered with HTTP 200, like any JSON-RPC error from a server.
// The same method sent as a notification has no id to answer and is malformed,
// since the extension defines both methods as requests, so it gets HTTP 400.
func WriteEventsWebhookRefusal(w http.ResponseWriter, id jsonrpc2.ID) error {
	status := http.StatusOK
	if !id.IsValid() {
		status = http.StatusBadRequest
	}
	return WriteJSONRPCError(w, status, EventsWebhookRefusal(id))
}

// callerIdentityWithheldKey is the context key set by WithCallerIdentityWithheld.
type callerIdentityWithheldKey struct{}

// WithCallerIdentityWithheld marks a request whose client credentials are
// removed before it reaches the backend, so the MCP server cannot tell callers
// apart. ParsingMiddleware refuses Events webhook requests carrying the mark.
func WithCallerIdentityWithheld(ctx context.Context) context.Context {
	return context.WithValue(ctx, callerIdentityWithheldKey{}, true)
}

// callerIdentityWithheld reports whether ctx carries WithCallerIdentityWithheld.
func callerIdentityWithheld(ctx context.Context) bool {
	withheld, _ := ctx.Value(callerIdentityWithheldKey{}).(bool)
	return withheld
}
