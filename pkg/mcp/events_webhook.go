// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"golang.org/x/exp/jsonrpc2"
)

// CodeEventsForbidden is the JSON-RPC error code the MCP Events extension
// defines for a request the server refuses (Forbidden).
const CodeEventsForbidden int64 = -32024

// CodeEventsUnsupported is the JSON-RPC error code the MCP Events extension
// defines for a well-formed request that asks for something not supported here.
const CodeEventsUnsupported int64 = -32026

// EventsPushUnsupported returns the JSON-RPC error body that refuses an
// events/stream request with id where push delivery cannot reach the client.
// Its data names the delivery mode, so a client falls back to polling. The id
// is omitted when it is not valid.
func EventsPushUnsupported(id jsonrpc2.ID) []byte {
	resp := map[string]any{"jsonrpc": "2.0", "error": map[string]any{
		"code":    CodeEventsUnsupported,
		"message": "Unsupported: push delivery is not available on this workload; use events/poll",
		"data":    map[string]string{"feature": "deliveryMode", "value": "push"},
	}}
	if id.IsValid() {
		resp["id"] = id.Raw()
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return EncodeJSONRPCError(&jsonrpc2.Response{ID: id, Error: jsonrpc2.NewError(CodeEventsUnsupported, "Unsupported")})
	}
	return body
}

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

// RefuseParsedEventsWebhook writes WriteEventsWebhookRefusal and reports true
// when the parse ParsingMiddleware stored for r is an events/subscribe or
// events/unsubscribe. It is for middleware that runs after the parser. It
// reports false, and writes nothing, when the request carries
// WithEventsRefusalOnStream: the transport answers on the client's stream.
func RefuseParsedEventsWebhook(w http.ResponseWriter, r *http.Request) bool {
	parsed := GetParsedMCPRequest(r.Context())
	if parsed == nil || !IsEventsWebhookMethod(parsed.Method) || eventsRefusalOnStream(r.Context()) {
		return false
	}
	slog.DebugContext(r.Context(), "refused an events webhook request: the server cannot see the caller",
		"method", parsed.Method)
	MarkDenied(r.Context(), DenialReasonEventsWebhookRefused)
	// An id the parser accepted always converts; a failure leaves it invalid.
	id, _ := ConvertToJSONRPC2ID(parsed.ID)
	_ = WriteEventsWebhookRefusal(w, id)
	return true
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

// eventsRefusalOnStreamKey is the context key set by WithEventsRefusalOnStream.
type eventsRefusalOnStreamKey struct{}

// WithEventsRefusalOnStream marks a request served by a transport that answers
// every response on the client's event stream and refuses Events webhook
// requests itself (the legacy SSE proxy). A client of that transport ignores
// the body of the POST and waits on the stream, so ParsingMiddleware and
// RefuseParsedEventsWebhook leave the refusal to the transport instead of
// answering the POST, which would leave the client waiting until it times out.
func WithEventsRefusalOnStream(ctx context.Context) context.Context {
	return context.WithValue(ctx, eventsRefusalOnStreamKey{}, true)
}

// eventsRefusalOnStream reports whether ctx carries WithEventsRefusalOnStream.
func eventsRefusalOnStream(ctx context.Context) bool {
	onStream, _ := ctx.Value(eventsRefusalOnStreamKey{}).(bool)
	return onStream
}
