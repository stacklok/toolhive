// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package audit provides audit logging functionality for ToolHive.
package audit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// LevelAudit is a custom audit log level - between Info and Warn
const LevelAudit = coreaudit.LevelAudit

// contextKey is an unexported type for context keys to avoid collisions
type contextKey struct{}

// backendInfoKey is the context key for storing backend routing information
var backendInfoKey = contextKey{}

// BackendInfo stores backend routing information that can be mutated by handlers.
// This allows handlers deep in the call stack to provide backend info to the audit middleware.
type BackendInfo struct {
	BackendName string
}

// WithBackendInfo returns a new context with BackendInfo attached.
func WithBackendInfo(ctx context.Context, info *BackendInfo) context.Context {
	return context.WithValue(ctx, backendInfoKey, info)
}

// BackendInfoFromContext retrieves BackendInfo from the context.
// Returns (nil, false) if BackendInfo is not found in the context.
func BackendInfoFromContext(ctx context.Context) (*BackendInfo, bool) {
	info, ok := ctx.Value(backendInfoKey).(*BackendInfo)
	return info, ok
}

// NewAuditLogger creates a new structured audit logger that writes to the
// specified writer, or to stdout when w is nil. It is toolhive-core's
// audit.NewAuditLogger: its lines carry level AUDIT but no logger=audit key,
// unlike the default logger of the Auditor and the WorkflowAuditor, and a
// logger given with WithLogger does not replace it.
func NewAuditLogger(w io.Writer) *slog.Logger {
	return coreaudit.NewAuditLogger(w)
}

// Auditor handles audit logging for HTTP requests.
//
// It builds its events in identity mode by default, and in builder mode when
// constructed with WithActorResolver; see WithActorResolver for the
// difference.
type Auditor struct {
	config        *Config
	auditLogger   *slog.Logger
	transportType string // e.g., "sse", "streamable-http"
	logWriter     io.Writer
	// subjectEnricher adds embedder-supplied subjects to each event; nil
	// leaves events unchanged.
	subjectEnricher SubjectEnricher
	// builder is set in builder mode and nil in identity mode.
	builder *eventBuilder
	// refusalLimiter bounds the refusals of builder mode; nil writes each.
	refusalLimiter *coreaudit.RefusalLimiter
	// credentialPassthroughHeaders are the credential headers forwarded to
	// backends; see WithCredentialPassthroughHeaders.
	credentialPassthroughHeaders []string
}

// NewAuditorWithTransport creates a new Auditor with the given configuration and transport information.
// opts set behavior that is configured from Go rather than the serialized Config,
// such as WithSubjectEnricher, WithLogger and WithActorResolver.
//
// Without WithLogger the auditor writes to stdout, or to config.LogFile, and
// every line carries level AUDIT and logger=audit. With WithLogger every event
// goes to the caller's logger, and a config that sets LogFile is rejected.
func NewAuditorWithTransport(config *Config, transportType string, opts ...Option) (*Auditor, error) {
	o := buildOptions(opts)
	if config == nil {
		config = DefaultConfig()
	}
	if o.refusalLimiter != nil && o.actorResolver == nil {
		return nil, errors.New("WithRefusalLimiter needs WithActorResolver: an auditor in identity mode writes no refusals")
	}

	auditLogger, logWriter, err := auditLoggerFor(config, o.logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create audit logger: %w", err)
	}

	return &Auditor{
		config:          config,
		auditLogger:     auditLogger,
		transportType:   transportType,
		logWriter:       logWriter,
		subjectEnricher: o.subjectEnricher,
		builder:         newEventBuilder(cmp.Or(config.Component, ComponentToolHive), o),
		refusalLimiter:  o.refusalLimiter,

		credentialPassthroughHeaders: o.credentialPassthroughHeaders,
	}, nil
}

// Close releases the auditor's log writer if it implements io.Closer. For a
// log file this releases the auditor's handle; the file itself closes when the
// last auditor writing to that path is closed. An auditor built with
// WithLogger owns no writer, so Close releases nothing.
// This should be called when the auditor is no longer needed to properly release resources.
func (a *Auditor) Close() error {
	return closeLogWriter(a.logWriter)
}

func closeLogWriter(logWriter io.Writer) error {
	if logWriter == nil || logWriter == os.Stdout || logWriter == os.Stderr {
		return nil
	}

	if closer, ok := logWriter.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// isSSETransport checks if the current transport is SSE
func (a *Auditor) isSSETransport() bool {
	return a.transportType == types.TransportTypeSSE.String()
}

// errorDetectionBufferSize is the maximum number of bytes buffered from the
// response body for JSON-RPC error detection. JSON-RPC error responses have
// the "error" field near the top of the object, and mcp.ParseMCPResponse
// reads the prefix token by token, so the rest of the body may be cut off.
// This buffer is allocated independently of IncludeResponseData. In an event
// stream it bounds what is kept of each event's data, not of the whole body.
const errorDetectionBufferSize = 512

// maxAuditErrorMessageLength caps the JSON-RPC error message length stored
// in audit event metadata to keep log entries compact.
const maxAuditErrorMessageLength = 256

const (
	// methodEventsStream is the MCP Events method that opens a push stream.
	methodEventsStream = "events/stream"
	// redactedValue replaces a secret in the captured request data.
	redactedValue = "[REDACTED]"
)

// responseWriter wraps http.ResponseWriter to capture response data and status.
type responseWriter struct {
	http.ResponseWriter
	statusCode    int
	body          *bytes.Buffer
	bodyOversized bool
	// errorDetectionBody is a small prefix buffer used exclusively for
	// JSON-RPC error detection. It is allocated when DetectApplicationErrors
	// is true, independent of IncludeResponseData. For an event stream it holds
	// a prefix of one event's data, chosen by errorEvents.
	errorDetectionBody *bytes.Buffer
	errorEvents        sseErrorReader
	auditor            *Auditor
	// recordStreamOpen runs on each write until it records the stream (then
	// streamRecorded is set), and unsets itself for a response that is none.
	recordStreamOpen func(chunk []byte) bool
	streamRecorded   bool
}

func (rw *responseWriter) WriteHeader(statusCode int) {
	rw.statusCode = statusCode
	rw.ResponseWriter.WriteHeader(statusCode)
}

func (rw *responseWriter) Write(data []byte) (int, error) {
	// Capture response data if configured
	if rw.auditor.config.IncludeResponseData && rw.body != nil {
		// Limit the size of captured data
		if len(data) <= rw.auditor.config.MaxDataSize-rw.body.Len() {
			rw.body.Write(data)
		} else {
			rw.body = nil
			rw.bodyOversized = true
		}
	}
	// Capture a small prefix for JSON-RPC error detection
	if rw.errorDetectionBody != nil && !rw.streamRecorded {
		if isEventStreamResponse(rw.Header()) {
			rw.errorDetectionBody.Reset()
			rw.errorDetectionBody.Write(rw.errorEvents.feed(data))
		} else {
			remaining := errorDetectionBufferSize - rw.errorDetectionBody.Len()
			rw.errorDetectionBody.Write(data[:min(len(data), remaining)])
		}
	}
	if rw.recordStreamOpen != nil && !rw.streamRecorded {
		rw.streamRecorded = rw.recordStreamOpen(data)
	}
	return rw.ResponseWriter.Write(data)
}

// Flush implements http.Flusher if the underlying ResponseWriter supports it.
func (rw *responseWriter) Flush() {
	if flusher, ok := rw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Unwrap exposes the underlying ResponseWriter so http.ResponseController
// can reach interfaces this wrapper does not re-implement (e.g. SetWriteDeadline).
func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// isMCPStreamOpenRequest returns true only for MCP "stream" opens:
// - SSE transport's SSE endpoint (GET + Accept: text/event-stream)
// - Streamable HTTP's GET stream (same header pattern)
// Everything else (including POST message sends) is non-sticky.
func (*Auditor) isMCPStreamOpenRequest(r *http.Request) bool {
	// Optional hardening: limit to your MCP base path(s)
	// if !strings.HasPrefix(r.URL.Path, a.config.MCPBasePath) { return false }

	if r.Method != http.MethodGet {
		return false
	}
	accept := r.Header.Get("Accept")
	return strings.Contains(strings.ToLower(accept), "text/event-stream")
}

// ensureAuditContext injects the mutable carriers the auditor reads after the
// inner chain returns: BackendInfo (backend routing), an auth.IdentityHolder
// (identity attached by an auth middleware running INSIDE audit), an
// mcp.ParsedRequestHolder (parsed MCP data from a parser running INSIDE
// audit), and an mcp.AuthzDenialMarker (refusals flagged by a check running
// INSIDE audit: the token validator's 401s, the authz middleware's 400 and
// policy 403s, and the vMCP's authorization gates and call binding; see
// mcp.AuthzDenialMarker). Each is only injected when absent so nested
// auditors share carriers.
func ensureAuditContext(r *http.Request) *http.Request {
	ctx := r.Context()
	changed := false
	if _, ok := BackendInfoFromContext(ctx); !ok {
		ctx = WithBackendInfo(ctx, &BackendInfo{})
		changed = true
	}
	if _, ok := auth.IdentityHolderFromContext(ctx); !ok {
		ctx = auth.WithIdentityHolder(ctx, &auth.IdentityHolder{})
		changed = true
	}
	if _, ok := mcp.ParsedRequestHolderFromContext(ctx); !ok {
		ctx = mcp.WithParsedRequestHolder(ctx, &mcp.ParsedRequestHolder{})
		changed = true
	}
	if _, ok := mcp.AuthzDenialMarkerFromContext(ctx); !ok {
		ctx = mcp.WithAuthzDenialMarker(ctx, &mcp.AuthzDenialMarker{})
		changed = true
	}
	if !changed {
		return r
	}
	return r.WithContext(ctx)
}

// Middleware creates an HTTP middleware that logs audit events.
//
// Each event is logged with the request context the middleware was given, so it
// carries only a request id set outside it. To record one, generate the id in a
// middleware that wraps this one and store it with toolhive-core's
// audit.ContextWithRequestID; it is then written to metadata.extra.request_id,
// on the events of requests an inner middleware refused too. An id set inside
// this middleware is never seen. The client's X-Request-ID header is never used
// as that id; it is recorded separately, as the client's claim, in
// source.extra.request_id.
func (a *Auditor) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = ensureAuditContext(r)

		// Read the source now: inner middleware can rewrite the request
		// headers (header forwarding sets configured ones), and the event must
		// record what the request arrived with.
		source := networkSource(r)

		// Handle MCP stream opens (SSE endpoint, streamable GET) specially:
		// these connections are long-lived, so instead of waiting for the
		// response to complete, the connection event is logged on the FIRST
		// write. By then any inner auth middleware has run, so the event
		// carries the authenticated identity (or records the 401/403 denial).
		if a.isMCPStreamOpenRequest(r) {
			sw := &streamOpenWriter{ResponseWriter: w, auditor: a, req: r, source: source}
			// Deferred BEFORE ServeHTTP so a panic in an inner handler still
			// produces the connection event during unwinding — some chains run
			// the recovery middleware OUTSIDE audit (e.g. the vMCP Serve path),
			// which would otherwise swallow the event entirely. If the stream
			// already logged on first write this is a no-op.
			defer sw.logOnce(http.StatusOK)
			next.ServeHTTP(sw, r)
			return
		}

		startTime := time.Now()

		// Capture request data if configured
		var requestData []byte
		var requestOversized bool
		if a.config.IncludeRequestData && r.Body != nil {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				// Always restore the body for the next handler
				r.Body = io.NopCloser(bytes.NewReader(body))
				// Only capture for auditing if within size limit
				if len(body) <= a.config.MaxDataSize {
					requestData = body
				} else {
					requestOversized = true
				}
			}
		}

		// Wrap the response writer to capture response data and status
		rw := &responseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK, // Default status
			auditor:        a,
		}

		if a.config.IncludeResponseData {
			rw.body = &bytes.Buffer{}
		}

		// Keep the JSON-RPC error detection prefix even when response data is omitted.
		if a.config.ShouldDetectApplicationErrors() {
			rw.errorDetectionBody = &bytes.Buffer{}
		}

		// An events/stream push stream lives until the client closes it, so it
		// is recorded once, at its first event with data: the backend has
		// answered by then, which headers a proxy may commit first do not show.
		// A JSON-RPC error there is the backend refusing the stream, so error
		// detection reads that data, not the framing, also when the stream ends
		// early or the data outgrows errorDetectionBufferSize. It is keyed on the
		// parsed method, not Mcp-Method. Other answers are recorded on completion.
		var first sseFirstEvent
		rw.recordStreamOpen = func(chunk []byte) bool {
			if mcpMethodFor(r) != methodEventsStream || !isEventStreamResponse(rw.Header()) {
				rw.recordStreamOpen = nil
				return false
			}
			data, done := first.feed(chunk)
			if rw.errorDetectionBody != nil {
				rw.errorDetectionBody.Reset()
				rw.errorDetectionBody.Write(data[:min(len(data), errorDetectionBufferSize)])
			}
			if !done {
				return false
			}
			first = sseFirstEvent{} // release what was buffered
			a.logAuditEvent(r, source, rw, requestData, requestOversized, time.Since(startTime), "")
			return true
		}

		// Log the audit event in a defer so panics (including http.ErrAbortHandler
		// from httputil.ReverseProxy when a client disconnects mid-response) are
		// still audited before re-panicking to net/http.
		defer func() {
			rec := recover()
			a.recordCompletion(r, source, rw, requestData, requestOversized, time.Since(startTime), rec)
			if rec != nil {
				panic(rec)
			}
		}()

		// Process the request
		next.ServeHTTP(rw, r)
	})
}

// recordCompletion writes the audit record for a request whose handler has
// returned, or panicked with rec. A push stream already recorded when it
// opened gets no second record when it ends: closing the stream is how a
// client ends a push subscription, and the http.ErrAbortHandler panic that
// causes is not a failure. Any other panic is a server fault and is recorded
// as an error, also for such a stream. The caller re-raises rec.
func (a *Auditor) recordCompletion(
	r *http.Request, source EventSource, rw *responseWriter, requestData []byte, requestOversized bool,
	duration time.Duration, rec any,
) {
	err, _ := rec.(error)
	aborted := errors.Is(err, http.ErrAbortHandler)
	switch {
	case rw.streamRecorded && (rec == nil || aborted):
		return
	case rec == nil:
		a.logAuditEvent(r, source, rw, requestData, requestOversized, duration, "")
	case aborted:
		a.logAuditEvent(r, source, rw, requestData, requestOversized, duration, OutcomeFailure)
	default:
		a.logAuditEvent(r, source, rw, requestData, requestOversized, duration, OutcomeError)
	}
}

// logAuditEvent creates and logs an audit event for the HTTP request.
// When outcomeOverride is non-empty (e.g. a panic or aborted response), it
// replaces the status-derived outcome so a cut-short 200 response is not
// recorded as a success. source is the event source read when the request
// entered the auditor.
func (a *Auditor) logAuditEvent(
	r *http.Request, source EventSource, rw *responseWriter, requestData []byte, requestOversized bool,
	duration time.Duration, outcomeOverride string,
) {
	// Determine event type based on the request
	eventType := a.determineEventType(r)

	outcome, refused, denialReason := a.requestOutcome(r, rw.statusCode, outcomeOverride)

	// When HTTP status indicates success, check for JSON-RPC errors
	// hidden inside HTTP 200 responses.
	var mcpResponse *mcp.ParsedMCPResponse
	if outcome == OutcomeSuccess && a.config.ShouldDetectApplicationErrors() {
		mcpResponse = a.detectApplicationError(rw)
		if mcpResponse != nil && mcpResponse.HasError {
			outcome = OutcomeApplicationError
		}
	}

	// Check if we should audit this event
	if !a.config.ShouldAuditEvent(eventType) {
		return
	}

	// Create the audit event. Its subjects are set last: builder mode takes
	// them from the actor instead.
	event := NewAuditEvent(eventType, source, outcome, nil, a.determineComponent(r))

	// Attach the RFC 8693 delegation chain, if the caller used a delegated token
	event.WithDelegationChain(a.extractDelegationChain(r))

	// Add target information
	target := a.extractTarget(r, eventType)
	if len(target) > 0 {
		event.WithTarget(target)
	}

	// Add metadata
	a.addMetadata(event, r, duration, rw)
	const sizeExceeded = "max_data_size_exceeded"
	if requestOversized {
		event.Metadata.Extra["request_body_omitted_reason"] = sizeExceeded
	}
	if rw.bodyOversized {
		event.Metadata.Extra["response_body_omitted_reason"] = sizeExceeded
	}
	if denialReason != "" {
		event.Metadata.Extra[MetadataExtraKeyDenialReason] = denialReason
	}

	// Attach JSON-RPC error details so operators can see the error code
	// and message without enabling full response data capture.
	if outcome == OutcomeApplicationError {
		if event.Metadata.Extra == nil {
			event.Metadata.Extra = make(map[string]any)
		}
		event.Metadata.Extra["jsonrpc_error_code"] = mcpResponse.ErrorCode
		msg := mcpResponse.ErrorMessage
		if len(msg) > maxAuditErrorMessageLength {
			// ToValidUTF8 drops the partial rune the byte cut can leave behind.
			msg = strings.ToValidUTF8(msg[:maxAuditErrorMessageLength], "")
		}
		event.Metadata.Extra["jsonrpc_error_message"] = msg
	}

	// Add request/response data if configured
	a.addEventData(event, r, rw, requestData)

	if a.builder != nil {
		// The target id is the MCP resource id when there is one, otherwise
		// the endpoint path.
		a.logBuilt(r, event, cmp.Or(target[TargetKeyName], target[TargetKeyEndpoint]), refused, denialReason)
		return
	}

	// Log the audit event
	event.Subjects = a.extractSubjects(r, eventType)
	event.LogTo(r.Context(), a.auditLogger, LevelAudit)
}

// requestOutcome returns the outcome for a request answered with statusCode,
// unless outcomeOverride (a panic or aborted response) replaces it, and
// whether a check inside the audit middleware marked it refused, with the
// reason it gave.
//
// A refusal flagged on the marker is a denial whatever its status: a 401 or
// 403 from a check inside the auditor (the token validator, an authorization
// policy, the vMCP's call binding), or the authz middleware's 400 for a
// request it refuses before message-level authorization could run, which
// determineOutcome would map to a generic failure. mcp.AuthzDenialMarker lists
// the checks that mark.
func (a *Auditor) requestOutcome(
	r *http.Request, statusCode int, outcomeOverride string,
) (outcome string, refused bool, reason string) {
	if outcomeOverride != "" {
		return outcomeOverride, false, ""
	}
	refused, reason = markedRefusal(r)
	if refused {
		return OutcomeDenied, true, reason
	}
	return a.determineOutcome(statusCode), false, ""
}

// mcpMethodFor returns the parsed MCP method for the request, whether the
// parser ran outside audit (context value) or inside it (holder filled by
// the parser and read back after the inner chain returns).
func mcpMethodFor(r *http.Request) string {
	if m := mcp.GetMCPMethod(r.Context()); m != "" {
		return m
	}
	if holder, ok := mcp.ParsedRequestHolderFromContext(r.Context()); ok && holder.Parsed != nil {
		return holder.Parsed.Method
	}
	return ""
}

// mcpResourceIDFor returns the parsed MCP resource ID for the request, with
// the same context-then-holder fallback as mcpMethodFor.
func mcpResourceIDFor(r *http.Request) string {
	if id := mcp.GetMCPResourceID(r.Context()); id != "" {
		return id
	}
	if holder, ok := mcp.ParsedRequestHolderFromContext(r.Context()); ok && holder.Parsed != nil {
		return holder.Parsed.ResourceID
	}
	return ""
}

// determineEventType determines the event type based on the HTTP request.
func (a *Auditor) determineEventType(r *http.Request) string {
	// First, try to get the parsed MCP method
	if mcpMethod := mcpMethodFor(r); mcpMethod != "" {
		return a.mapMCPMethodToEventType(mcpMethod)
	}

	// Handle SSE connection establishment
	if a.isSSETransport() && r.Method == http.MethodGet {
		return EventTypeSSEConnection
	}
	// Handle MCP message endpoints that weren't parsed (malformed requests)
	if a.isSSETransport() && r.Method == http.MethodPost {
		return EventTypeMCPRequest
	}

	// Default for non-MCP requests
	return EventTypeHTTPRequest
}

// mapMCPMethodToEventType maps MCP method names to event types.
func (*Auditor) mapMCPMethodToEventType(mcpMethod string) string {
	switch mcpMethod {
	case "initialize":
		return EventTypeMCPInitialize
	case "tools/call":
		return EventTypeMCPToolCall
	case "tools/list":
		return EventTypeMCPToolsList
	case "resources/read":
		return EventTypeMCPResourceRead
	case "resources/list":
		return EventTypeMCPResourcesList
	case "prompts/get":
		return EventTypeMCPPromptGet
	case "prompts/list":
		return EventTypeMCPPromptsList
	case "events/poll", methodEventsStream, "events/subscribe", "events/unsubscribe":
		return EventTypeMCPEventSubscribe
	case "events/list":
		return EventTypeMCPEventsList
	case "notifications/message":
		return EventTypeMCPNotification
	case "ping":
		return EventTypeMCPPing
	case "logging/setLevel":
		return EventTypeMCPLogging
	case "completion/complete":
		return EventTypeMCPCompletion
	case "notifications/roots/list_changed":
		return EventTypeMCPRootsListChanged
	default:
		return EventTypeMCPRequest
	}
}

// determineOutcome determines the outcome based on the HTTP status code.
func (*Auditor) determineOutcome(statusCode int) string {
	switch {
	case statusCode >= 200 && statusCode < 300:
		return OutcomeSuccess
	case statusCode == 401 || statusCode == 403:
		return OutcomeDenied
	case statusCode >= 400 && statusCode < 500:
		return OutcomeFailure
	case statusCode >= 500:
		return OutcomeError
	default:
		return OutcomeSuccess
	}
}

// detectApplicationError inspects the captured prefix of the response body, or
// of an event's data in an event stream, for a top-level JSON-RPC error. The
// prefix may end mid-body; ParseMCPResponse still finds an error whose "error"
// member starts within it.
func (*Auditor) detectApplicationError(rw *responseWriter) *mcp.ParsedMCPResponse {
	if rw.errorDetectionBody == nil {
		return nil
	}
	return mcp.ParseMCPResponse(rw.errorDetectionBody.Bytes())
}

// networkSource returns the network source of an event about the HTTP
// request r: the connection address as source.value, and the client's own
// claims (user agent, X-Request-ID, X-Forwarded-For) in source.extra. The
// Auditor and the AuthServerAuditor both record sources through it.
func networkSource(r *http.Request) EventSource {
	ip := clientIP(r)

	source := EventSource{
		Type:  SourceTypeNetwork,
		Value: ip,
		Extra: make(map[string]any),
	}

	// Add user agent if available
	if userAgent := r.Header.Get("User-Agent"); userAgent != "" {
		source.Extra[SourceExtraKeyUserAgent] = userAgent
	}

	// The client's X-Request-ID is recorded as its claim, like the user agent.
	// Behind a proxy that forwards its own id in this header, it is the value
	// that joins the event to the proxy's access log.
	if requestID := r.Header.Get("X-Request-ID"); requestID != "" {
		source.Extra[SourceExtraKeyRequestID] = requestID
	}

	// X-Forwarded-For is recorded as the client's claim too, never as
	// source.value. A reader who knows how many hops their proxies append can
	// read the client from the right end, so a long value keeps its tail.
	if forwardedFor := forwardedForClaim(r.Header); forwardedFor != "" {
		source.Extra[SourceExtraKeyForwardedFor] = forwardedFor
	}

	return source
}

// maxForwardedForLength caps the X-Forwarded-For value recorded in
// source.extra, in bytes.
const maxForwardedForLength = 512

// forwardedForClaim returns the request's X-Forwarded-For entries, every
// header line joined with ", ". A value over maxForwardedForLength keeps its
// last bytes, starting at the first whole entry within them, since the
// entries a trusted proxy appends are at the end.
func forwardedForClaim(h http.Header) string {
	value := strings.Join(h.Values("X-Forwarded-For"), ", ")
	if len(value) <= maxForwardedForLength {
		return value
	}
	tail := value[len(value)-maxForwardedForLength:]
	if i := strings.IndexByte(tail, ','); i >= 0 {
		return strings.TrimLeft(tail[i+1:], " ")
	}
	return tail
}

// clientIP returns the address of the connection the request arrived on,
// from RemoteAddr. Behind a proxy that is the proxy's address.
//
// X-Forwarded-For and X-Real-IP are never used here: a client can set both, so
// they cannot be trusted as the source of an audit event. X-Forwarded-For is
// recorded as the client's claim in source.extra.forwarded_for instead. To
// find the original client behind a proxy that sets X-Request-ID, join the
// event's source.extra.request_id to the proxy's access log.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}

	return r.RemoteAddr
}

// extractSubjectsFromIdentity extracts subject information from an Identity.
// This helper ensures consistent fallback order and validation across all auditors.
// Fallback order for user: Name → PreferredUsername → Email → Subject
func extractSubjectsFromIdentity(identity *auth.Identity) map[string]string {
	subjects := make(map[string]string)

	// Extract user ID (subject)
	if identity.Subject != "" {
		subjects[SubjectKeyUserID] = identity.Subject
	}

	// Extract user name with fallback order: Name → PreferredUsername → Email → Subject
	if identity.Name != "" {
		subjects[SubjectKeyUser] = identity.Name
	} else if preferredUsername, ok := identity.Claims["preferred_username"].(string); ok && preferredUsername != "" {
		subjects[SubjectKeyUser] = preferredUsername
	} else if identity.Email != "" {
		subjects[SubjectKeyUser] = identity.Email
	} else if identity.Subject != "" {
		subjects[SubjectKeyUser] = identity.Subject
	}

	// Add client information if available
	if clientName, ok := identity.Claims["client_name"].(string); ok && clientName != "" {
		subjects[SubjectKeyClientName] = clientName
	}

	if clientVersion, ok := identity.Claims["client_version"].(string); ok && clientVersion != "" {
		subjects[SubjectKeyClientVersion] = clientVersion
	}

	return subjects
}

// extractDelegationChainFromIdentity returns the RFC 8693 delegation chain
// carried by the identity, bound to maxDepth, or nil when there is none.
// The identity layer (auth.AdmissionPolicy.Identity) always parses at
// auth.DefaultMaxDelegationDepth, so a larger maxDepth requires re-parsing the
// raw "act" claim — rebinding an already-parsed chain can only shrink it. The
// re-parse is only trusted when it yields at least as many hops as are
// already parsed, so it can widen the chain but never narrow it.
func extractDelegationChainFromIdentity(identity *auth.Identity, maxDepth int) *coreaudit.DelegationChain {
	if identity == nil {
		return nil
	}
	rawAct := identity.Claims["act"]
	chain := identity.DelegationChain
	existingHops := 0
	if chain != nil {
		existingHops = len(chain.Chain)
	}
	if rawAct != nil && (chain.IsZero() ||
		(chain.Truncated && maxDepth > existingHops)) {
		parsed := coreaudit.ParseDelegationChain(rawAct, maxDepth)
		if !parsed.IsZero() && len(parsed.Chain) >= existingHops {
			return parsed
		}
	}
	if !chain.IsZero() {
		return rebindDelegationChain(chain, maxDepth)
	}
	return nil
}

// rebindDelegationChain applies maxDepth to an already-parsed chain: hops
// beyond the cap are dropped (keeping the outermost hops, so Chain[0] — the
// current actor — is preserved), the chain is marked truncated, and the
// omitted count accounts for both hops truncated at parse time and hops
// dropped by this re-binding.
func rebindDelegationChain(chain *coreaudit.DelegationChain, maxDepth int) *coreaudit.DelegationChain {
	if maxDepth <= 0 {
		maxDepth = coreaudit.DefaultMaxDelegationDepth
	}
	bound := *chain
	if len(bound.Chain) > maxDepth {
		bound.Omitted += len(bound.Chain) - maxDepth
		bound.Chain = bound.Chain[:maxDepth]
		bound.Truncated = true
	}
	return &bound
}

// identityFromRequest resolves the authenticated identity for the request.
// The context value is present when an auth middleware runs OUTSIDE audit;
// the holder covers the audit-wraps-auth arrangement, where the identity
// attached for inner handlers is published back up via auth.WithIdentity.
func identityFromRequest(r *http.Request) (*auth.Identity, bool) {
	if identity, ok := auth.IdentityFromContext(r.Context()); ok {
		return identity, true
	}
	if holder, hok := auth.IdentityHolderFromContext(r.Context()); hok && holder.Identity != nil {
		return holder.Identity, true
	}
	return nil, false
}

// extractSubjects extracts subject information from the HTTP request,
// including any subjects the configured SubjectEnricher adds. eventType is
// the event being built, used only to label an enricher panic.
func (a *Auditor) extractSubjects(r *http.Request, eventType string) map[string]string {
	subjects := make(map[string]string)

	// Extract user information from Identity.
	identity, ok := identityFromRequest(r)
	if ok {
		subjects = extractSubjectsFromIdentity(identity)
	}

	applySubjectEnricher(r.Context(), a.subjectEnricher, identity, eventType, subjects)

	// If no user found in claims, set anonymous
	if subjects[SubjectKeyUser] == "" {
		subjects[SubjectKeyUser] = "anonymous"
	}

	return subjects
}

// extractDelegationChain extracts the RFC 8693 delegation chain from the
// HTTP request's identity, or nil when there is no identity or no chain.
func (a *Auditor) extractDelegationChain(r *http.Request) *coreaudit.DelegationChain {
	identity, ok := identityFromRequest(r)
	if !ok {
		return nil
	}
	return extractDelegationChainFromIdentity(identity, a.config.MaxDelegationDepthOrDefault())
}

// determineComponent determines the component name based on the request.
func (a *Auditor) determineComponent(_ *http.Request) string {
	// Use the component from configuration if set
	if a.config.Component != "" {
		return a.config.Component
	}
	// For MCP requests, we could extract the server name from the path or headers
	// For now, we'll use a default component name
	return ComponentToolHive
}

// extractTarget extracts target information from the HTTP request.
func (*Auditor) extractTarget(r *http.Request, eventType string) map[string]string {
	target := make(map[string]string)

	target[TargetKeyEndpoint] = r.URL.Path
	target[TargetKeyMethod] = r.Method

	// Add MCP method if available from parsed data
	if mcpMethod := mcpMethodFor(r); mcpMethod != "" {
		target[TargetKeyMethod] = mcpMethod
	}

	// Add resource ID if available from parsed data
	if resourceID := mcpResourceIDFor(r); resourceID != "" {
		target[TargetKeyName] = resourceID
	}

	// Add event-specific target information
	switch eventType {
	case EventTypeMCPToolCall:
		target[TargetKeyType] = TargetTypeTool
	case EventTypeMCPResourceRead:
		target[TargetKeyType] = TargetTypeResource
	case EventTypeMCPPromptGet:
		target[TargetKeyType] = TargetTypePrompt
	default:
		target[TargetKeyType] = "endpoint"
	}

	return target
}

// addMetadata adds metadata to the audit event.
func (a *Auditor) addMetadata(event *AuditEvent, r *http.Request, duration time.Duration, rw *responseWriter) {
	if event.Metadata.Extra == nil {
		event.Metadata.Extra = make(map[string]any)
	}

	// Add duration
	event.Metadata.Extra[MetadataExtraKeyDuration] = duration.Milliseconds()

	// Add transport information
	if a.isSSETransport() {
		event.Metadata.Extra[MetadataExtraKeyTransport] = "sse"
	} else {
		event.Metadata.Extra[MetadataExtraKeyTransport] = "http"
	}

	// Add response size if available
	if rw.body != nil {
		event.Metadata.Extra[MetadataExtraKeyResponseSize] = rw.body.Len()
	}

	// Add backend routing information from context if available.
	// BackendInfo is populated upstream: by the backend-enrichment middleware on the
	// vMCP legacy path, or by the vMCP Serve-path session handlers (which label the
	// request directly). Either way the value is written before this runs.
	if backendInfo, ok := BackendInfoFromContext(r.Context()); ok && backendInfo != nil && backendInfo.BackendName != "" {
		event.Metadata.Extra["backend_name"] = backendInfo.BackendName
	}

	stampAdmittedAfterExpiry(r, event)
	stampTraceContext(r.Context(), event)
	stampRequestID(r.Context(), event)
	a.stampCredentialPassthrough(r, event)
}

// stampCredentialPassthrough records the names of the forwarded credential
// headers that r carries, never their values. It adds nothing when there are none.
func (a *Auditor) stampCredentialPassthrough(r *http.Request, event *AuditEvent) {
	var present []string
	for _, name := range a.credentialPassthroughHeaders {
		if r.Header.Get(name) != "" {
			present = append(present, http.CanonicalHeaderKey(name))
		}
	}
	if len(present) > 0 {
		event.Metadata.Extra[MetadataExtraKeyCredentialPassthrough] = present
	}
}

// stampAdmittedAfterExpiry marks the event of a request whose access token the
// validator accepted after it expired, and records the operation ID of the call
// the request belongs to when the token's mcp_tool_call entry names one. It
// adds nothing for any other request.
func stampAdmittedAfterExpiry(r *http.Request, event *AuditEvent) {
	identity, ok := identityFromRequest(r)
	if !ok || identity == nil || identity.AdmittedAfterExpiry.IsZero() {
		return
	}
	event.Metadata.Extra[MetadataExtraKeyAdmittedAfterExpiry] = true
	if operationID := callOperationID(identity.Claims); operationID != "" {
		event.Metadata.Extra[MetadataExtraKeyOperationID] = operationID
	}
}

// callOperationID returns the operation_id of the first mcp_tool_call entry in
// the claims' authorization_details, or "" when there is none.
func callOperationID(claims map[string]any) string {
	details, _ := claims["authorization_details"].([]any)
	for _, detail := range details {
		entry, _ := detail.(map[string]any)
		if typ, _ := entry["type"].(string); typ == toolcalldetails.Type {
			operationID, _ := entry["operation_id"].(string)
			return operationID
		}
	}
	return ""
}

// stampTraceContext records the trace and span IDs carried by ctx on the event,
// so an audit record can be joined to the distributed trace of the request that
// produced it. It adds nothing when ctx carries no valid span context, which is
// the case when the request arrived without a traceparent and tracing is off.
func stampTraceContext(ctx context.Context, event *AuditEvent) {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return
	}
	if event.Metadata.Extra == nil {
		event.Metadata.Extra = make(map[string]any)
	}
	event.Metadata.Extra[MetadataExtraKeyTraceID] = sc.TraceID().String()
	event.Metadata.Extra[MetadataExtraKeySpanID] = sc.SpanID().String()
}

// stampRequestID records the request id ctx carries, set with toolhive-core's
// audit.ContextWithRequestID, as metadata.extra.request_id. It adds nothing
// when ctx carries none. The id is never taken from the request: the program
// that embeds the auditor generates it. A client-sent X-Request-ID goes to
// source.extra.request_id instead (see networkSource).
func stampRequestID(ctx context.Context, event *AuditEvent) {
	requestID, ok := coreaudit.RequestIDFromContext(ctx)
	if !ok {
		return
	}
	if event.Metadata.Extra == nil {
		event.Metadata.Extra = make(map[string]any)
	}
	event.Metadata.Extra[MetadataExtraKeyRequestID] = requestID
}

// addEventData adds request/response data to the audit event if configured.
func (a *Auditor) addEventData(event *AuditEvent, _ *http.Request, rw *responseWriter, requestData []byte) {
	if !a.config.IncludeRequestData && !a.config.IncludeResponseData {
		return
	}

	data := make(map[string]any)

	if a.config.IncludeRequestData && len(requestData) > 0 {
		// Decode as the MCP parser does (it accepts a leading UTF-8 BOM), so
		// every request the backend receives is redacted. A body that looks
		// like JSON but does not decode is refused by the parser and not stored
		// verbatim, as redaction cannot reach it. Other bodies are stored as sent.
		body := bytes.TrimPrefix(requestData, mcp.UTF8BOM)
		var requestJSON any
		if err := json.Unmarshal(body, &requestJSON); err == nil {
			redactDeliverySecret(requestJSON)
			data["request"] = requestJSON
		} else if looksLikeJSON(body) {
			data["request"] = undecodableRequestPlaceholder
		} else {
			data["request"] = string(requestData)
		}
	}

	if a.config.IncludeResponseData && rw.body != nil && rw.body.Len() > 0 {
		responseData := rw.body.Bytes()
		// Try to parse as JSON, otherwise store as string
		var responseJSON any
		if err := json.Unmarshal(responseData, &responseJSON); err == nil {
			data["response"] = responseJSON
		} else {
			data["response"] = string(responseData)
		}
	}

	if len(data) > 0 {
		if dataBytes, err := json.Marshal(data); err == nil {
			rawMsg := json.RawMessage(dataBytes)
			event.WithData(&rawMsg)
		}
	}
}

// streamOpenWriter wraps the ResponseWriter for MCP stream-open requests
// (SSE endpoint, streamable GET). It logs the connection audit event exactly
// once, on the first WriteHeader/Write, so the event reflects the actual
// outcome (200 stream established, 401/403 denied by inner middleware) and
// carries the identity the inner auth middleware attached by that point.
type streamOpenWriter struct {
	http.ResponseWriter
	auditor *Auditor
	req     *http.Request
	// source is the event source read when the request entered the auditor.
	source EventSource
	logged bool
}

func (sw *streamOpenWriter) WriteHeader(statusCode int) {
	// Informational (1xx) responses are not the final status — don't consume
	// the one-shot connection event on them.
	if statusCode >= http.StatusOK {
		sw.logOnce(statusCode)
	}
	sw.ResponseWriter.WriteHeader(statusCode)
}

func (sw *streamOpenWriter) Write(data []byte) (int, error) {
	// An implicit WriteHeader(200) happens on first Write.
	sw.logOnce(http.StatusOK)
	return sw.ResponseWriter.Write(data)
}

// Flush implements http.Flusher if the underlying ResponseWriter supports it.
// A flush commits the response headers with an implicit 200, so it counts as
// the stream being established — log the connection event here too, otherwise
// a handler that flushes before its first write would delay (or, on a stream
// that only ever flushes, lose) the event.
func (sw *streamOpenWriter) Flush() {
	sw.logOnce(http.StatusOK)
	if flusher, ok := sw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Unwrap exposes the underlying ResponseWriter so http.ResponseController
// can reach interfaces this wrapper does not re-implement (e.g. SetWriteDeadline).
func (sw *streamOpenWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

// logOnce logs the stream connection event with the given status on the first
// call; subsequent calls are no-ops.
func (sw *streamOpenWriter) logOnce(statusCode int) {
	if sw.logged {
		return
	}
	sw.logged = true
	sw.auditor.logSSEConnectionEvent(sw.req, sw.source, statusCode)
}

// logSSEConnectionEvent logs an audit event for SSE connection initiation.
// source is the event source read when the request entered the auditor.
func (a *Auditor) logSSEConnectionEvent(r *http.Request, source EventSource, statusCode int) {
	// Honor the configured event-type filter, like logAuditEvent does.
	if !a.config.ShouldAuditEvent(EventTypeSSEConnection) {
		return
	}

	// Create the audit event for SSE connection. A stream open refused by a
	// check that marks its refusals is a denial with its reason. Its subjects
	// are set last: builder mode takes them from the actor instead.
	outcome, refused, denialReason := a.requestOutcome(r, statusCode, "")
	event := NewAuditEvent(EventTypeSSEConnection, source, outcome, nil, a.determineComponent(r))

	// Attach the RFC 8693 delegation chain, if the caller used a delegated token
	event.WithDelegationChain(a.extractDelegationChain(r))

	// Add target information
	target := map[string]string{
		"endpoint": r.URL.Path,
		"method":   r.Method,
		"type":     "sse_endpoint",
	}
	event.WithTarget(target)

	// Add metadata
	event.Metadata.Extra = map[string]any{
		"transport":  a.transportType,
		"user_agent": r.Header.Get("User-Agent"),
	}
	if denialReason != "" {
		event.Metadata.Extra[MetadataExtraKeyDenialReason] = denialReason
	}
	stampAdmittedAfterExpiry(r, event)
	stampTraceContext(r.Context(), event)
	stampRequestID(r.Context(), event)
	a.stampCredentialPassthrough(r, event)

	if a.builder != nil {
		a.logBuilt(r, event, r.URL.Path, refused, denialReason)
		return
	}

	// Log the event
	event.Subjects = a.extractSubjects(r, EventTypeSSEConnection)
	event.LogTo(r.Context(), a.auditLogger, LevelAudit)
}

// markedRefusal reports whether a check inside the audit middleware flagged
// the request as refused on its mcp.AuthzDenialMarker, and the reason it gave.
func markedRefusal(r *http.Request) (bool, string) {
	if marker, ok := mcp.AuthzDenialMarkerFromContext(r.Context()); ok && marker.Denied {
		return true, marker.Reason
	}
	return false, ""
}

// logBuilt logs event in builder mode. event was assembled by identity mode's
// rules, without subjects; targetID is its target's id. refused reports
// whether a check inside the audit middleware marked the request as refused,
// and reason is the reason it gave.
//
// A refusal is built for the resolved actor, or for an anonymous one when
// there is none, and written through the refusal limiter when there is one.
// Any other event with no actor is built for an anonymous actor when the
// request has no identity and failed with outcome error, and otherwise for no
// actor, which the builder refuses and counts as no_actor. Every event but a
// refusal is written directly to the auditor's logger.
//
// A build error writes nothing: the builder counts every event it fails to
// build, and logging each would let callers flood the operator log.
func (a *Auditor) logBuilt(r *http.Request, event *AuditEvent, targetID string, refused bool, reason string) {
	identity, hasIdentity := identityFromRequest(r)
	ctx := eventContext(r.Context(), identity, event.Type)
	actor, hasActor := a.builder.actor(ctx)

	if refused {
		if !hasActor {
			actor = coreaudit.NewAnonymousActor()
		}
		events, err := a.builder.newRefusal(ctx, event, targetID, actor, reason)
		if err != nil {
			return // counted by the builder; see the doc comment
		}
		if a.refusalLimiter != nil {
			a.refusalLimiter.LogEvents(ctx, events)
			return
		}
		coreaudit.LogEvents(ctx, a.auditLogger, events)
		return
	}

	// The service failed before it could verify the caller.
	if !hasActor && !hasIdentity && event.Outcome == OutcomeError {
		actor = coreaudit.NewAnonymousActor()
	}
	events, err := a.builder.newEvent(ctx, event, targetID, actor)
	if err != nil {
		return // counted by the builder, as no_actor when there is no actor
	}
	coreaudit.LogEvents(ctx, a.auditLogger, events)
}

// isEventStreamResponse reports whether header labels the body text/event-stream.
func isEventStreamResponse(header http.Header) bool {
	mediaType, _, _ := strings.Cut(header.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
}

// sseFirstEvent reads an SSE stream one write at a time, up to its first event
// with data. It keeps only that event's data and the unfinished line while it
// may be a data field: other lines, such as comments, are dropped as they arrive.
type sseFirstEvent struct {
	line []byte // the unfinished line
	skip bool   // the unfinished line is not a data field
	cr   bool   // the last line ended with '\r'
	data []byte // the data of the event being read, lines joined by '\n'
}

// feed reads chunk and returns the data read so far, the unfinished line's
// included, and whether the first event with data is complete or it, or its
// unfinished line, outgrew errorDetectionBufferSize: it is then read as it stands.
func (s *sseFirstEvent) feed(chunk []byte) ([]byte, bool) {
	for _, c := range chunk {
		afterCR := s.cr
		s.cr = c == '\r'
		switch {
		case c == '\n' && afterCR: // the rest of a "\r\n" line end
		case c == '\r' || c == '\n':
			if !s.skip && len(s.line) == 0 && len(s.data) > 0 {
				return s.data, true
			}
			s.data = appendSSEData(s.data, s.line)
			s.line, s.skip = nil, false
		case !s.skip:
			s.line = append(s.line, c)
			if s.skip = !bytes.HasPrefix(s.line, sseDataField) && !bytes.HasPrefix(sseDataField, s.line); s.skip {
				s.line = nil
			}
		}
	}
	data := appendSSEData(slices.Clone(s.data), s.line)
	return data, len(data) > errorDetectionBufferSize || len(s.line) > len(sseDataField)+errorDetectionBufferSize
}

var sseDataField = []byte("data:")

// appendSSEData appends the value of line to data if line is a data field.
func appendSSEData(data, line []byte) []byte {
	v, ok := bytes.CutPrefix(line, sseDataField)
	if v = bytes.TrimSpace(v); !ok || len(v) == 0 {
		return data
	}
	if len(data) > 0 {
		data = append(data, '\n')
	}
	return append(data, v...)
}

// sseErrorReader finds the JSON-RPC error in an SSE stream, read one write at a
// time. The server may send notifications and requests of its own before its
// response, so it reads event by event until one is an error. It keeps at most
// errorDetectionBufferSize bytes of an event's data and drops the rest.
type sseErrorReader struct {
	line  []byte // the start of the unfinished line
	cr    bool   // the last line ended with '\r', and a '\n' after it is not a line
	data  []byte // the start of the unfinished event's data, lines joined by '\n'
	found bool   // data is an error: nothing after it is read
}

// feed reads chunk and returns the data of the event that is an error or, while
// there is none, the data read so far of the unfinished event, which is all
// there is of the last one when the stream ends without a closing blank line.
func (s *sseErrorReader) feed(chunk []byte) []byte {
	for !s.found && len(chunk) > 0 {
		if s.cr { // the rest of a "\r\n" line end
			s.cr = false
			chunk = bytes.TrimPrefix(chunk, []byte{'\n'})
			continue
		}
		end := bytes.IndexAny(chunk, "\r\n")
		line := chunk
		if end >= 0 {
			line = chunk[:end]
		}
		room := len(sseDataField) + 1 + errorDetectionBufferSize - len(s.line)
		s.line = append(s.line, line[:min(len(line), room)]...)
		if end < 0 {
			break
		}
		s.cr = chunk[end] == '\r'
		chunk = chunk[end+1:]
		if len(s.line) > 0 {
			s.data = s.withLine()
			s.line = s.line[:0]
		} else if s.found = mcp.ParseMCPResponse(s.data).HasError; !s.found {
			s.data = nil // a blank line ended an event that is no error
		}
	}
	return s.withLine()
}

// withLine returns the data read so far, the unfinished line's included.
func (s *sseErrorReader) withLine() []byte {
	data := appendSSEData(slices.Clone(s.data), s.line)
	return data[:min(len(data), errorDetectionBufferSize)]
}

// redactDeliverySecret replaces params.delivery.secret, the key a webhook
// receiver signs deliveries with, with redactedValue in a decoded request body,
// in place. It does so whichever method the body names, matching member names
// as leniently as a backend decoder might (see memberNameMatches), in each
// batch element.
func redactDeliverySecret(body any) {
	switch v := body.(type) {
	case []any:
		for _, element := range v {
			redactDeliverySecret(element)
		}
	case map[string]any:
		for _, params := range objectMembersFold(v, "params") {
			for _, delivery := range objectMembersFold(params, "delivery") {
				for name := range delivery {
					if memberNameMatches(name, "secret") {
						delivery[name] = redactedValue
					}
				}
			}
		}
	}
}

// objectMembersFold returns the object values of obj's members whose name
// matches name (see memberNameMatches).
func objectMembersFold(obj map[string]any, name string) []map[string]any {
	var members []map[string]any
	for key, value := range obj {
		if member, ok := value.(map[string]any); ok && memberNameMatches(key, name) {
			members = append(members, member)
		}
	}
	return members
}

// memberNameMatches reports whether member is name, or an alias a lenient
// decoder reads as name: another letter case, '_' or '-', a U+0000 suffix.
func memberNameMatches(member, name string) bool {
	return member == name || strings.EqualFold(member, name) || mcp.MemberNameAliases(member, name)
}

// undecodableRequestPlaceholder replaces a request body that may hold a JSON
// object but does not decode: its secret could not be redacted.
const undecodableRequestPlaceholder = "[OMITTED: request body is not valid JSON]"

// looksLikeJSON reports whether body may contain a JSON object.
func looksLikeJSON(body []byte) bool {
	// Any '{' counts: an object may follow a prefix, a second byte order mark
	// or a UTF-16 encoding, none of which json.Unmarshal decodes.
	return bytes.IndexByte(body, '{') >= 0
}
