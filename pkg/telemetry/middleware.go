// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive-core/telemetry/metrics"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

const (
	// instrumentationName is the name of this instrumentation package
	instrumentationName = "github.com/stacklok/toolhive/pkg/telemetry"
	// methodPromptsGet is the MCP method name for prompts/get
	methodPromptsGet = "prompts/get"
	// networkTransportTCP is the OTEL value for TCP transport
	networkTransportTCP = "tcp"
	// networkProtocolHTTP is the OTEL value for HTTP protocol
	networkProtocolHTTP = "http"
	// maxLabelValueBytes bounds the length of client-controlled metric label
	// values. Cumulative metric readers (Prometheus, OTLP PeriodicReader) keep
	// every distinct attribute set resident for the process lifetime, so an
	// unbounded label value (e.g. an 8 MB MCP method name) stays in memory
	// permanently and can exhaust the pod. This caps the byte length; the OTEL
	// SDK's 2000-series limit caps the count. Spans are left untruncated on
	// purpose — they are sampled and ephemeral, and the OTEL MCP semconv wants
	// the real value.
	maxLabelValueBytes = 128
	// labelTruncationMarker is appended to truncated label values so consumers
	// can tell a value was clamped.
	labelTruncationMarker = "..."
)

// longLivedStreamMethods are the MCP methods whose request is a push stream
// that stays open until the client closes it. They are left out of the
// request-duration histograms. The exclusion is by method, so an answer that
// is not a stream (a denial, a JSON-RPC error) is left out too, which keeps
// the histograms free of these methods altogether.
var longLivedStreamMethods = map[string]bool{
	"events/stream":        true,
	"subscriptions/listen": true,
}

// MCPHistogramBuckets are the bucket boundaries defined by the MCP OTEL semantic conventions
// for MCP server histograms (e.g. mcp.server.operation.duration).
// See https://github.com/open-telemetry/semantic-conventions/blob/main/docs/gen-ai/mcp.md
var MCPHistogramBuckets = metrics.BucketsMCPSemconv()

// HTTPMiddleware provides OpenTelemetry instrumentation for HTTP requests.
type HTTPMiddleware struct {
	config         Config
	tracerProvider trace.TracerProvider
	tracer         trace.Tracer
	meterProvider  metric.MeterProvider
	meter          metric.Meter
	serverName     string
	transport      string

	// Metrics
	requestCounter    metric.Int64Counter
	requestDuration   metric.Float64Histogram
	operationDuration metric.Float64Histogram
	activeConnections metric.Int64UpDownCounter
	toolCallCounter   metric.Int64Counter
}

// NewHTTPMiddleware creates a new HTTP middleware for OpenTelemetry instrumentation.
// serverName is the name of the MCP server (e.g., "github", "fetch")
// transport is the backend transport type ("stdio", "sse", or "streamable-http").
func NewHTTPMiddleware(
	config Config,
	tracerProvider trace.TracerProvider,
	meterProvider metric.MeterProvider,
	serverName, transport string,
) types.MiddlewareFunction {
	meter := meterProvider.Meter(instrumentationName)

	// Initialize metrics
	requestCounter, err := meter.Int64Counter(
		"toolhive_mcp_requests", // The exporter adds the _total suffix automatically
		metric.WithDescription("Total number of MCP requests"),
	)
	if err != nil {
		slog.Debug("failed to create request counter metric", "error", err)
	}

	requestDuration, err := meter.Float64Histogram(
		"toolhive_mcp_request_duration", // The exporter adds the _seconds suffix automatically
		metric.WithDescription("Duration of MCP requests in seconds"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(MCPHistogramBuckets...),
	)
	if err != nil {
		slog.Debug("failed to create request duration metric", "error", err)
	}

	activeConnections, err := meter.Int64UpDownCounter(
		"toolhive_mcp_active_connections",
		metric.WithDescription("Number of active MCP connections"),
	)
	if err != nil {
		slog.Debug("failed to create active connections metric", "error", err)
	}

	operationDuration, err := meter.Float64Histogram(
		"mcp.server.operation.duration",
		metric.WithDescription("Duration of MCP server operations"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(MCPHistogramBuckets...),
	)
	if err != nil {
		slog.Debug("failed to create operation duration metric", "error", err)
	}

	toolCallCounter, err := meter.Int64Counter(
		"toolhive_mcp_tool_calls",
		metric.WithDescription("Total number of MCP tool calls"),
	)
	if err != nil {
		slog.Debug("failed to create tool call counter metric", "error", err)
	}

	middleware := &HTTPMiddleware{
		config:            config,
		tracerProvider:    tracerProvider,
		tracer:            tracerProvider.Tracer(instrumentationName),
		meterProvider:     meterProvider,
		meter:             meter,
		serverName:        serverName,
		transport:         transport,
		requestCounter:    requestCounter,
		requestDuration:   requestDuration,
		operationDuration: operationDuration,
		activeConnections: activeConnections,
		toolCallCounter:   toolCallCounter,
	}

	return middleware.Handler
}

// Handler implements the middleware function that wraps HTTP handlers.
// This middleware should be placed after the MCP parsing middleware in the chain
// to leverage the parsed MCP data.
// Note: Panic recovery is handled by the dedicated recovery middleware. This
// middleware recovers a panic only to finalize the span and metrics, then
// re-raises it.
func (m *HTTPMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		// Handle SSE endpoints specially - they are long-lived connections
		// that don't follow the normal request/response pattern
		if strings.HasSuffix(r.URL.Path, "/sse") {
			// Record SSE connection establishment immediately
			m.recordSSEConnection(ctx, r)

			// Track active SSE connections with defer to ensure decrement on close
			sseAttrs := metric.WithAttributes(
				attribute.String("server", m.serverName),
				attribute.String("transport", m.transport),
				attribute.String("connection_type", "sse"),
			)
			m.activeConnections.Add(ctx, 1, sseAttrs)
			defer m.activeConnections.Add(ctx, -1, sseAttrs)

			// Pass through to SSE handler - blocks for the lifetime of the SSE connection
			next.ServeHTTP(w, r)
			return
		}

		// Normal HTTP request handling
		// Reuse an outer holder (for example, audit's) so webhook mutations are
		// visible to every wrapper. When there is no outer holder, install one for
		// telemetry itself and seed it with the parse published by the parser.
		parsedHolder, ok := mcpparser.ParsedRequestHolderFromContext(ctx)
		if !ok {
			parsedHolder = &mcpparser.ParsedRequestHolder{
				Parsed: mcpparser.GetParsedMCPRequest(ctx),
			}
			ctx = mcpparser.WithParsedRequestHolder(ctx, parsedHolder)
		} else if parsedHolder.Parsed == nil {
			parsedHolder.Parsed = mcpparser.GetParsedMCPRequest(ctx)
		}

		// Extract trace context from incoming request headers
		ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(r.Header))

		// Extract trace context from MCP _meta field if present.
		// Per the MCP OTEL spec, servers should use traceparent/tracestate from
		// params._meta as the parent span context. This takes priority over HTTP
		// headers since _meta is the MCP-specified propagation mechanism.
		if parsedMCP := mcpparser.GetParsedMCPRequest(ctx); parsedMCP != nil && parsedMCP.Meta != nil {
			carrier := NewMetaCarrier(parsedMCP.Meta)
			ctx = otel.GetTextMapPropagator().Extract(ctx, carrier)
		}

		// Increment active connections
		m.activeConnections.Add(ctx, 1, metric.WithAttributes(
			attribute.String("server", m.serverName),
			attribute.String("transport", m.transport),
		))
		defer m.activeConnections.Add(ctx, -1, metric.WithAttributes(
			attribute.String("server", m.serverName),
			attribute.String("transport", m.transport),
		))

		// Start the request span before rate limiting. MCP identity is populated
		// after the inner chain returns because a mutating webhook may republish a
		// different method, resource, or argument set while the request is in flight.
		ctx, span := m.tracer.Start(
			ctx,
			fmt.Sprintf("%s %s", r.Method, r.URL.Path),
			trace.WithSpanKind(trace.SpanKindServer),
		)

		// Create a response writer wrapper to capture response details
		rw := &responseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
			bytesWritten:   0,
			requestCtx:     r.Context(),
		}

		// Add HTTP attributes
		m.addHTTPAttributes(span, r)

		// Add environment variables as attributes
		m.addEnvironmentAttributes(span)

		// Record request start time
		startTime := time.Now()

		// Finalize in a defer so a request that ends in a panic is still named,
		// attributed, and counted. httputil.ReverseProxy panics with
		// http.ErrAbortHandler when the client goes away, which is how every
		// HTTP push stream ends; any other panic is re-raised as well, so the
		// HTTP server still sees it. A deferred span.End records the panic that
		// unwinds through it as an exception event: the span of a client abort
		// is ended before the panic is re-raised, so it gets none.
		defer func() {
			rec := recover()
			if m.finishRequest(ctx, span, r, rw, parsedHolder, time.Since(startTime), rec) {
				span.End()
			} else {
				defer span.End()
			}
			if rec != nil {
				panic(rec)
			}
		}()

		// Call the next handler with the instrumented context
		next.ServeHTTP(rw, r.WithContext(ctx))
	})
}

// finishRequest names the span, adds the MCP attributes, finalizes the span,
// and records the request metrics once the inner chain has returned or
// panicked with rec. It reports whether the client aborted the request.
func (m *HTTPMiddleware) finishRequest(
	ctx context.Context,
	span trace.Span,
	r *http.Request,
	rw *responseWriter,
	parsedHolder *mcpparser.ParsedRequestHolder,
	duration time.Duration,
	rec any,
) bool {
	// A mutating webhook publishes its replacement parse through the shared
	// holder. Use that final parse for all MCP identity exported by telemetry.
	finalCtx := contextWithFinalParsedMCPRequest(ctx, parsedHolder)
	if spanName := m.createSpanName(finalCtx); spanName != "" {
		span.SetName(spanName)
	}
	m.addMCPAttributes(finalCtx, span, r)

	// net/http cancels the request context when the client goes away, and on
	// HTTP/1 in the very Write to the connection that fails. A write error with
	// the context live came from a wrapping writer, such as a middleware that
	// withholds the response: a server-side failure, not a client abort.
	clientAborted := false
	clientGone := isCanceled(r.Context())
	switch {
	case rec != nil && (!isAbortPanic(rec) || !clientGone):
		// Any other panic is a server fault, whatever status was written
		// before it: record it as the 500 the recovery middleware would have
		// answered, not as the default 200. So is http.ErrAbortHandler with the
		// client still there: httputil.ReverseProxy also raises it when the
		// upstream body fails mid-copy.
		rw.statusCode = http.StatusInternalServerError
	case rec != nil:
		clientAborted = true
	default:
		// The client left before the response started: nothing was written,
		// or only what the handler wrote once it saw the client gone, such as
		// the transparent proxy's 502. A context canceled after the response
		// started, for example once an SSE answer is complete, is not an abort.
		clientAborted = isCanceled(r.Context()) && (!rw.headerWritten || rw.startedAfterCancel)
	}
	if clientAborted {
		span.SetAttributes(attribute.Bool("mcp.request.client_aborted", true))
	}
	m.finalizeSpan(span, rw, duration, clientAborted)
	m.recordMetrics(finalCtx, r, rw, duration)
	return clientAborted
}

// isCanceled reports whether ctx was canceled, which net/http does when the
// client goes away.
func isCanceled(ctx context.Context) bool {
	return ctx != nil && errors.Is(ctx.Err(), context.Canceled)
}

// isAbortPanic reports whether rec is the http.ErrAbortHandler panic that
// httputil.ReverseProxy raises when the client disconnects.
func isAbortPanic(rec any) bool {
	err, ok := rec.(error)
	return ok && errors.Is(err, http.ErrAbortHandler)
}

func contextWithFinalParsedMCPRequest(
	ctx context.Context,
	holder *mcpparser.ParsedRequestHolder,
) context.Context {
	if holder == nil || holder.Parsed == nil || holder.Parsed == mcpparser.GetParsedMCPRequest(ctx) {
		return ctx
	}
	return context.WithValue(ctx, mcpparser.MCPRequestContextKey, holder.Parsed)
}

func (*HTTPMiddleware) createSpanName(ctx context.Context) string {
	parsedMCP := mcpparser.GetParsedMCPRequest(ctx)
	if parsedMCP == nil || parsedMCP.Method == "" {
		return ""
	}
	// OTEL MCP semconv: span name should be "{mcp.method.name} {target}"
	// where target is the tool/prompt/resource name when available.
	if parsedMCP.ResourceID != "" {
		return parsedMCP.Method + " " + parsedMCP.ResourceID
	}
	return parsedMCP.Method
}

// addHTTPAttributes adds standard HTTP attributes to the span.
func (m *HTTPMiddleware) addHTTPAttributes(span trace.Span, r *http.Request) {
	// New OTEL HTTP semantic convention attributes (always emitted)
	span.SetAttributes(
		attribute.String("http.request.method", r.Method),
		attribute.String("url.full", r.URL.String()),
		attribute.String("url.scheme", r.URL.Scheme),
		attribute.String("server.address", r.Host),
		attribute.String("url.path", r.URL.Path),
		attribute.String("user_agent.original", r.UserAgent()),
	)

	if r.ContentLength > 0 {
		span.SetAttributes(attribute.Int64("http.request.body.size", r.ContentLength))
	}

	if r.URL.RawQuery != "" {
		span.SetAttributes(attribute.String("url.query", r.URL.RawQuery))
	}

	// Legacy attribute names (emitted only when UseLegacyAttributes is true)
	if m.config.UseLegacyAttributes {
		span.SetAttributes(
			attribute.String("http.method", r.Method),
			attribute.String("http.url", r.URL.String()),
			attribute.String("http.scheme", r.URL.Scheme),
			attribute.String("http.host", r.Host),
			attribute.String("http.target", r.URL.Path),
			attribute.String("http.user_agent", r.UserAgent()),
		)

		if contentLength := r.Header.Get("Content-Length"); contentLength != "" {
			span.SetAttributes(attribute.String("http.request_content_length", contentLength))
		}

		if r.URL.RawQuery != "" {
			span.SetAttributes(attribute.String("http.query", r.URL.RawQuery))
		}
	}
}

func (m *HTTPMiddleware) addEnvironmentAttributes(span trace.Span) {
	// Include environment variables from host machine as configured
	// Only environment variables specified in the config will be read and included
	for _, envVar := range m.config.EnvironmentVariables {
		// A "NAME=value" assignment must not become part of the span attribute key.
		if envVar == "" || strings.Contains(envVar, "=") {
			continue // Skip empty or assignment-style environment variable names
		}

		value := os.Getenv(envVar)
		// Always set the attribute, even if the environment variable is empty
		// This helps distinguish between unset variables and empty string values
		span.SetAttributes(
			attribute.String(fmt.Sprintf("environment.%s", envVar), value),
		)
	}
}

// addMCPAttributes adds MCP-specific attributes using the parsed MCP data from context.
func (m *HTTPMiddleware) addMCPAttributes(ctx context.Context, span trace.Span, r *http.Request) {
	// Get parsed MCP request from context (set by MCP parsing middleware)
	parsedMCP := mcpparser.GetParsedMCPRequest(ctx)
	if parsedMCP == nil {
		// No MCP data available, this might be a non-MCP request (e.g., health check)
		return
	}

	// New OTEL MCP semantic convention attributes (always emitted)
	span.SetAttributes(
		attribute.String("mcp.method.name", parsedMCP.Method),
		attribute.String("rpc.system.name", "jsonrpc"),
		attribute.String("jsonrpc.protocol.version", "2.0"),
	)

	if parsedMCP.ID != nil {
		span.SetAttributes(attribute.String("jsonrpc.request.id", formatRequestID(parsedMCP.ID)))
	}

	// Resource URI: only set for resource-related methods
	if parsedMCP.ResourceID != "" {
		switch parsedMCP.Method {
		case "resources/read", "resources/subscribe", "resources/unsubscribe", "notifications/resources/updated":
			span.SetAttributes(attribute.String("mcp.resource.uri", parsedMCP.ResourceID))
		}
	}

	// Legacy attribute names (emitted only when UseLegacyAttributes is true)
	if m.config.UseLegacyAttributes {
		span.SetAttributes(
			attribute.String("mcp.method", parsedMCP.Method),
			attribute.String("rpc.system", "jsonrpc"),
			attribute.String("rpc.service", "mcp"),
		)

		if parsedMCP.ID != nil {
			span.SetAttributes(attribute.String("mcp.request.id", formatRequestID(parsedMCP.ID)))
		}

		if parsedMCP.ResourceID != "" {
			span.SetAttributes(attribute.String("mcp.resource.id", parsedMCP.ResourceID))
		}
	}

	// Add method-specific attributes
	m.addMethodSpecificAttributes(span, parsedMCP)

	// Extract server name from the request
	serverName := m.extractServerName(r)
	span.SetAttributes(attribute.String("mcp.server.name", serverName))

	// Add network, client, and session attributes
	backendTransport := m.extractBackendTransport(r)
	m.addNetworkAttributes(span, r, backendTransport)

	if m.config.UseLegacyAttributes {
		span.SetAttributes(attribute.String("mcp.transport", backendTransport))
	}

	// Add batch indicator
	if parsedMCP.IsBatch {
		span.SetAttributes(attribute.Bool("mcp.is_batch", true))
	}
}

// addNetworkAttributes adds network, client, and session attributes to the span.
func (*HTTPMiddleware) addNetworkAttributes(span trace.Span, r *http.Request, backendTransport string) {
	networkTransport, protocolName, backendProtocolVersion := mapTransport(backendTransport)
	span.SetAttributes(attribute.String("network.transport", networkTransport))
	if protocolName != "" {
		span.SetAttributes(attribute.String("network.protocol.name", protocolName))
	}
	if backendProtocolVersion != "" {
		span.SetAttributes(attribute.String("mcp.backend.protocol.version", backendProtocolVersion))
	}

	// HTTP protocol version from the incoming request
	if protocolVer := httpProtocolVersion(r); protocolVer != "" {
		span.SetAttributes(attribute.String("network.protocol.version", protocolVer))
	}

	// Client address and port
	if clientAddr, clientPort := parseRemoteAddr(r.RemoteAddr); clientAddr != "" {
		span.SetAttributes(attribute.String("client.address", clientAddr))
		if clientPort > 0 {
			span.SetAttributes(attribute.Int("client.port", clientPort))
		}
	}

	// Session ID if available
	if sessionID := r.Header.Get("Mcp-Session-Id"); sessionID != "" {
		span.SetAttributes(attribute.String("mcp.session.id", sessionID))
	}

	// MCP protocol version from the streamable HTTP transport header
	if mcpVersion := r.Header.Get("MCP-Protocol-Version"); mcpVersion != "" {
		span.SetAttributes(attribute.String("mcp.protocol.version", mcpVersion))
	}
}

// addMethodSpecificAttributes adds attributes specific to certain MCP methods.
// Despite the name, the mcp.client.name block below runs for every method: under
// the Modern (stateless) MCP revision there is no initialize request, so per-request
// _meta.clientInfo is the only source of client attribution. It is a no-op for
// Legacy requests, which carry no _meta.clientInfo and still get mcp.client.name
// from the "initialize" case below.
func (m *HTTPMiddleware) addMethodSpecificAttributes(span trace.Span, parsedMCP *mcpparser.ParsedMCPRequest) {
	if name, ok := parsedMCP.ClientInfo["name"].(string); ok && name != "" {
		span.SetAttributes(attribute.String("mcp.client.name", name))
	}

	switch parsedMCP.Method {
	case string(mcp.MethodToolsCall):
		// New gen_ai namespace attributes (always emitted)
		if parsedMCP.ResourceID != "" {
			span.SetAttributes(attribute.String("gen_ai.tool.name", parsedMCP.ResourceID))
		}
		span.SetAttributes(attribute.String("gen_ai.operation.name", "execute_tool"))

		sanitizedArgs := m.toolCallArguments(parsedMCP.Arguments)
		if sanitizedArgs != "" {
			span.SetAttributes(attribute.String("gen_ai.tool.call.arguments", sanitizedArgs))
		}

		// Legacy names
		if m.config.UseLegacyAttributes {
			if parsedMCP.ResourceID != "" {
				span.SetAttributes(attribute.String("mcp.tool.name", parsedMCP.ResourceID))
			}
			if sanitizedArgs != "" {
				span.SetAttributes(attribute.String("mcp.tool.arguments", sanitizedArgs))
			}
		}

	case methodPromptsGet:
		// New gen_ai namespace attribute (always emitted)
		if parsedMCP.ResourceID != "" {
			span.SetAttributes(attribute.String("gen_ai.prompt.name", parsedMCP.ResourceID))
		}

		// Legacy name
		if m.config.UseLegacyAttributes {
			if parsedMCP.ResourceID != "" {
				span.SetAttributes(attribute.String("mcp.prompt.name", parsedMCP.ResourceID))
			}
		}

	case "initialize":
		if parsedMCP.ResourceID != "" {
			span.SetAttributes(attribute.String("mcp.client.name", parsedMCP.ResourceID))
		}
	}
}

// extractServerName extracts the MCP server name from the HTTP request.
// It checks for an explicit X-MCP-Server-Name header first, then falls back to the
// configured server name. This approach is more reliable than parsing URL paths since
// the server name is already known during middleware construction.
func (m *HTTPMiddleware) extractServerName(r *http.Request) string {
	// Check for explicit server name header (for advanced routing scenarios)
	if serverName := r.Header.Get("X-MCP-Server-Name"); serverName != "" {
		return serverName
	}

	// Always use the configured server name - this is the correct server name
	// that was passed during middleware construction and doesn't depend on URL structure
	//
	// NOTE: Previously this function attempted to parse server names from URL paths by
	// splitting r.URL.Path and filtering out known endpoint segments like "sse", "messages",
	// "api", "v1", etc. This approach was fundamentally flawed because:
	// 1. It incorrectly treated endpoint names like "message" as server names
	// 2. It made assumptions about URL structure that don't always hold
	// 3. The actual server name is already available via m.serverName
	// Adding more exclusions (like "message") would just be treating symptoms, not the root cause.
	return m.serverName
}

// extractBackendTransport determines the backend transport type.
// ToolHive supports multiple transport types: stdio, sse, streamable-http.
func (m *HTTPMiddleware) extractBackendTransport(r *http.Request) string {
	// Try to get transport info from custom headers (if set by proxy)
	if transport := r.Header.Get("X-MCP-Transport"); transport != "" {
		return transport
	}

	return m.transport
}

func mapTransport(mcpTransport string) (networkTransport, protocolName, protocolVersion string) {
	switch mcpTransport {
	case "stdio":
		return "pipe", "", ""
	case "sse":
		return networkTransportTCP, networkProtocolHTTP, "1.1"
	case "streamable-http":
		return networkTransportTCP, networkProtocolHTTP, ""
	default:
		return networkTransportTCP, networkProtocolHTTP, ""
	}
}

// httpProtocolVersion extracts the HTTP protocol version from the request.
func httpProtocolVersion(r *http.Request) string {
	if r.ProtoMajor == 0 {
		return ""
	}
	if r.ProtoMajor >= 2 && r.ProtoMinor == 0 {
		return strconv.Itoa(r.ProtoMajor)
	}
	return fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)
}

// parseRemoteAddr parses the remote address into host and port.
func parseRemoteAddr(remoteAddr string) (string, int) {
	if remoteAddr == "" {
		return "", 0
	}
	host, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr, 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return host, 0
	}
	return host, port
}

// toolCallArguments returns the sanitized arguments to record on a tools/call
// span, or "" when the configuration leaves tool-call content off spans.
func (m *HTTPMiddleware) toolCallArguments(arguments map[string]interface{}) string {
	if m.config.OmitToolCallContent {
		return ""
	}
	return m.sanitizeArguments(arguments)
}

// sanitizeArguments converts arguments to a safe string representation.
func (m *HTTPMiddleware) sanitizeArguments(arguments map[string]interface{}) string {
	if len(arguments) == 0 {
		return ""
	}

	// redactValue returns a map for a map input, so the assertion always holds.
	redacted, _ := m.redactValue(arguments).(map[string]interface{})

	// Create a sanitized representation
	var parts []string
	for key, value := range redacted {
		// Limit value length and convert to string
		valueStr := fmt.Sprintf("%v", value)
		valueStr = truncateUTF8(valueStr, 100)

		parts = append(parts, fmt.Sprintf("%s=%s", key, valueStr))
	}

	result := strings.Join(parts, ", ")
	result = truncateUTF8(result, 200)

	return result
}

// redactValue returns a copy of value in which every map entry under a
// sensitive key, at any depth, is replaced with "[REDACTED]". Maps and slices
// are copied at each level, so the caller's arguments are never modified.
func (m *HTTPMiddleware) redactValue(value interface{}) interface{} {
	switch v := value.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for key, inner := range v {
			if m.isSensitiveKey(key) {
				out[key] = "[REDACTED]"
				continue
			}
			out[key] = m.redactValue(inner)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, inner := range v {
			out[i] = m.redactValue(inner)
		}
		return out
	default:
		return value
	}
}

// isSensitiveKey checks if a key might contain sensitive information.
func (*HTTPMiddleware) isSensitiveKey(key string) bool {
	sensitivePatterns := []string{
		"password", "token", "secret", "key", "auth", "credential",
		"api_key", "access_token", "refresh_token", "private",
	}

	keyLower := strings.ToLower(key)
	for _, pattern := range sensitivePatterns {
		if strings.Contains(keyLower, pattern) {
			return true
		}
	}
	return false
}

// formatRequestID converts the request ID to a string representation.
func formatRequestID(id interface{}) string {
	switch v := id.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// finalizeSpan adds response attributes and sets the span status. The status
// follows the HTTP status, except that a 5xx answer to a client that went away
// (clientAborted) leaves it Unset: the transparent proxy answers 502 when the
// client leaves before the upstream does, which is not a server fault.
func (m *HTTPMiddleware) finalizeSpan(span trace.Span, rw *responseWriter, duration time.Duration, clientAborted bool) {
	// New OTEL HTTP semantic convention response attributes (always emitted)
	span.SetAttributes(
		attribute.Int("http.response.status_code", rw.statusCode),
		attribute.Int64("http.response.body.size", rw.bytesWritten),
	)

	// Legacy response attributes
	if m.config.UseLegacyAttributes {
		span.SetAttributes(
			attribute.Int("http.status_code", rw.statusCode),
			attribute.Int64("http.response_content_length", rw.bytesWritten),
			attribute.Float64("http.duration_ms", float64(duration.Nanoseconds())/1e6),
		)
	}

	// Set span status based on HTTP status code per OTEL semconv
	switch {
	case rw.statusCode >= 500 && clientAborted:
		// Abandoned by the client: leave the status Unset, with no error.type.
	case rw.statusCode >= 500:
		// 5xx: Server errors set span status to Error with error.type
		span.SetStatus(codes.Error, fmt.Sprintf("HTTP %d", rw.statusCode))
		span.SetAttributes(attribute.String("error.type", strconv.Itoa(rw.statusCode)))
	case rw.statusCode >= 400:
		// 4xx: Client errors leave span status Unset (not server errors per OTEL semconv)
	case clientAborted && (!rw.headerWritten || rw.startedAfterCancel):
		// The client left before any response, or the response started after
		// it left: nobody got the 200, so the span does not claim a success.
	default:
		// 2xx/3xx: Success
		span.SetStatus(codes.Ok, "")
	}
}

// responseWriter wraps http.ResponseWriter to capture response details.
type responseWriter struct {
	http.ResponseWriter
	statusCode    int
	bytesWritten  int64
	headerWritten bool // Guard against double WriteHeader calls

	// requestCtx is the incoming request's context, and startedAfterCancel
	// records whether it was already canceled when the response started, so
	// a response written after the client left is told apart from one the
	// client received in full.
	requestCtx         context.Context
	startedAfterCancel bool
}

// startResponse marks the response as started.
func (rw *responseWriter) startResponse() {
	rw.headerWritten = true
	rw.startedAfterCancel = isCanceled(rw.requestCtx)
}

// WriteHeader captures the status code. Guards against duplicate calls which
// can cause panics in Go's reverse proxy (http: superfluous response.WriteHeader call).
func (rw *responseWriter) WriteHeader(statusCode int) {
	if rw.headerWritten {
		return // Silently ignore duplicate WriteHeader calls
	}
	rw.startResponse()
	rw.statusCode = statusCode
	rw.ResponseWriter.WriteHeader(statusCode)
}

// Write captures the number of bytes written.
// Note: Write() implicitly calls WriteHeader(200) on the underlying ResponseWriter
// if headers haven't been written yet. This is standard HTTP behavior - once headers
// are written, the status code cannot be changed. We track this to accurately record
// what actually happened and to prevent subsequent WriteHeader() calls from panicking.
//
// Important: If a non-200 status code is needed, WriteHeader() MUST be called BEFORE Write().
// Once Write() is called first, the status code is fixed at 200 and cannot be changed.
func (rw *responseWriter) Write(data []byte) (int, error) {
	// If headers haven't been written yet, Write() will implicitly write them with status 200.
	// This is what the underlying ResponseWriter actually does - we're tracking what happened,
	// not forcing a status code. Mark headers as written to prevent subsequent WriteHeader()
	// calls from panicking.
	if !rw.headerWritten {
		rw.startResponse()
		rw.statusCode = http.StatusOK // Write() implicitly uses 200 - this is what actually happened
	}

	n, err := rw.ResponseWriter.Write(data)
	rw.bytesWritten += int64(n)
	return n, err
}

// Flush implements http.Flusher if the underlying ResponseWriter supports it.
func (rw *responseWriter) Flush() {
	if flusher, ok := rw.ResponseWriter.(http.Flusher); ok {
		if !rw.headerWritten { // net/http commits a 200 on a flush before any header
			rw.startResponse()
		}
		flusher.Flush()
	}
}

// truncateUTF8 shortens s to at most maxBytes bytes, backing up to a UTF-8 rune
// boundary so a multi-byte character is never split, and appends "..." when
// the value was truncated.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	limit := maxBytes
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "..."
}

// truncateLabelValue bounds a client-controlled metric label value to
// maxLabelValueBytes, clamping on a UTF-8 rune boundary so the result is never
// invalid UTF-8, and appending labelTruncationMarker to signal truncation.
// Values within the cap are returned unchanged. Use this only for metric
// labels; span attributes keep the full value.
func truncateLabelValue(s string) string {
	if len(s) <= maxLabelValueBytes {
		return s
	}
	// Reserve room for the marker so the returned value stays within the cap.
	limit := maxLabelValueBytes - len(labelTruncationMarker)
	// Back up to a rune boundary so we never split a multi-byte character.
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + labelTruncationMarker
}

// isGETEventStream reports whether the request is a standalone SSE stream (a GET
// with no MCP request), as long-lived as a push stream.
func isGETEventStream(r *http.Request, rw *responseWriter) bool {
	mediaType, _, _ := mime.ParseMediaType(rw.Header().Get("Content-Type"))
	return r.Method == http.MethodGet && mediaType == "text/event-stream"
}

// recordMetrics records request metrics.
func (m *HTTPMiddleware) recordMetrics(ctx context.Context, r *http.Request, rw *responseWriter, duration time.Duration) {
	// Get MCP method from context if available
	mcpMethod := mcpparser.GetMCPMethod(ctx)
	if mcpMethod == "" {
		mcpMethod = "unknown"
	}

	// Determine status (success/error)
	status := "success"
	if rw.statusCode >= 400 {
		status = "error"
	}

	// Get the resource ID from the parsed MCP request if available.
	// For tools/call this is the tool name, for resources/read the URI,
	// and for prompts/get the prompt name.
	mcpResourceID := ""
	if parsedMCP := mcpparser.GetParsedMCPRequest(ctx); parsedMCP != nil {
		mcpResourceID = parsedMCP.ResourceID
	}

	// Common attributes for all metrics
	attrs := metric.WithAttributes(
		attribute.String("method", r.Method),
		attribute.String("status_code", strconv.Itoa(rw.statusCode)),
		attribute.String("status", status),
		attribute.String("mcp_method", truncateLabelValue(mcpMethod)),
		attribute.String("mcp_resource_id", truncateLabelValue(mcpResourceID)),
		attribute.String("server", m.serverName),
		attribute.String("transport", m.transport),
	)

	// Record request count
	m.requestCounter.Add(ctx, 1, attrs)

	// A push stream lasts as long as the client keeps it open, minutes to
	// days, so its duration would skew the percentiles of every other method.
	// It is counted above and tracked by the active-connections gauge instead.
	recordDuration := !longLivedStreamMethods[mcpMethod] && !isGETEventStream(r, rw)

	// Record request duration
	if recordDuration {
		m.requestDuration.Record(ctx, duration.Seconds(), attrs)
	}

	// Record OTEL MCP spec mcp.server.operation.duration for actual MCP requests.
	// Only POST requests carry a JSON-RPC body; GET (SSE stream open) and DELETE
	// (session termination) are valid Streamable HTTP lifecycle requests with no
	// MCP method to record. An unknown method on a POST indicates either a
	// misconfigured middleware chain (see #3687) or a parse failure.
	if mcpMethod != "unknown" {
		if recordDuration {
			m.recordOperationDuration(ctx, r, mcpMethod, mcpResourceID, rw.statusCode, duration)
		}
	} else if r.Method == http.MethodPost {
		//nolint:gosec // G706: HTTP method and URL path from request
		slog.Warn("mcp method could not be determined, middleware may be misconfigured",
			"http_method", r.Method, "path", r.URL.Path)
	}

	// For tools/call, record tool-specific metrics
	if mcpMethod == string(mcp.MethodToolsCall) {
		if parsedMCP := mcpparser.GetParsedMCPRequest(ctx); parsedMCP != nil && parsedMCP.ResourceID != "" {
			toolAttrs := metric.WithAttributes(
				attribute.String("server", m.serverName),
				attribute.String("tool", truncateLabelValue(parsedMCP.ResourceID)),
				attribute.String("status", status),
			)
			m.toolCallCounter.Add(ctx, 1, toolAttrs)
		}
	}
}

// recordOperationDuration records the mcp.server.operation.duration metric
// per the OTEL MCP semantic conventions.
func (m *HTTPMiddleware) recordOperationDuration(
	ctx context.Context, r *http.Request, mcpMethod, resourceID string, statusCode int, duration time.Duration,
) {
	networkTransport, protocolName, _ := mapTransport(m.transport)

	specAttrs := []attribute.KeyValue{
		attribute.String("mcp.method.name", truncateLabelValue(mcpMethod)),
		attribute.String("jsonrpc.protocol.version", "2.0"),
		attribute.String("network.transport", networkTransport),
	}
	if protocolName != "" {
		specAttrs = append(specAttrs, attribute.String("network.protocol.name", protocolName))
	}
	if pv := httpProtocolVersion(r); pv != "" {
		specAttrs = append(specAttrs, attribute.String("network.protocol.version", pv))
	}

	// error.type: Conditionally required on error.
	// NOTE: This only captures HTTP-level errors (5xx). JSON-RPC errors returned
	// with HTTP 200 are not yet captured here — that requires response body parsing
	// which is tracked as future work (rpc.response.status_code, error.type for
	// JSON-RPC error codes like -32601).
	if statusCode >= 500 {
		specAttrs = append(specAttrs, attribute.String("error.type", strconv.Itoa(statusCode)))
	}

	// Method-specific attributes
	switch mcpMethod {
	case string(mcp.MethodToolsCall):
		specAttrs = append(specAttrs, attribute.String("gen_ai.operation.name", "execute_tool"))
		if resourceID != "" {
			specAttrs = append(specAttrs, attribute.String("gen_ai.tool.name", truncateLabelValue(resourceID)))
		}
	case methodPromptsGet:
		if resourceID != "" {
			specAttrs = append(specAttrs, attribute.String("gen_ai.prompt.name", truncateLabelValue(resourceID)))
		}
	}

	m.operationDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(specAttrs...))
}

// recordSSEConnection records telemetry for SSE connection establishment.
// SSE connections are long-lived and don't follow the normal request/response pattern,
// so we record the connection establishment event immediately.
func (m *HTTPMiddleware) recordSSEConnection(ctx context.Context, r *http.Request) {
	// Create a short-lived span for SSE connection establishment
	spanName := "sse.connection_established"
	_, span := m.tracer.Start(ctx, spanName, trace.WithSpanKind(trace.SpanKindServer))

	// Add HTTP attributes for the connection
	m.addHTTPAttributes(span, r)

	// Add SSE-specific attributes
	networkTransport, protocolName, backendProtocolVersion := mapTransport(m.transport)
	span.SetAttributes(
		attribute.String("sse.event_type", "connection_established"),
		attribute.String("mcp.server.name", m.serverName),
		attribute.String("network.transport", networkTransport),
	)
	if protocolName != "" {
		span.SetAttributes(attribute.String("network.protocol.name", protocolName))
	}
	if backendProtocolVersion != "" {
		span.SetAttributes(attribute.String("mcp.backend.protocol.version", backendProtocolVersion))
	}
	if protocolVer := httpProtocolVersion(r); protocolVer != "" {
		span.SetAttributes(attribute.String("network.protocol.version", protocolVer))
	}
	if m.config.UseLegacyAttributes {
		span.SetAttributes(attribute.String("mcp.transport", m.transport))
	}

	// End the span immediately since this is just the connection establishment
	span.SetStatus(codes.Ok, "SSE connection established")
	span.End()

	// Record SSE connection metrics
	attrs := metric.WithAttributes(
		attribute.String("method", r.Method),
		attribute.String("status_code", "200"), // SSE connections start with 200
		attribute.String("status", "success"),
		attribute.String("mcp_method", "sse_connection"),
		attribute.String("server", m.serverName),
		attribute.String("transport", m.transport),
	)

	// Record the connection establishment
	m.requestCounter.Add(ctx, 1, attrs)
}

// Factory middleware type constant
const (
	MiddlewareType = "telemetry"
)

// FactoryMiddlewareParams represents the parameters for telemetry middleware
type FactoryMiddlewareParams struct {
	Config     *Config `json:"config"`
	ServerName string  `json:"server_name"`
	Transport  string  `json:"transport"`
}

// FactoryMiddleware wraps telemetry middleware functionality for factory pattern
type FactoryMiddleware struct {
	provider          *Provider
	middleware        types.MiddlewareFunction
	prometheusHandler http.Handler
}

// Handler returns the middleware function used by the proxy.
func (m *FactoryMiddleware) Handler() types.MiddlewareFunction {
	return m.middleware
}

// Close cleans up any resources used by the middleware.
func (m *FactoryMiddleware) Close() error {
	if m.provider != nil {
		return m.provider.Shutdown(context.Background())
	}
	return nil
}

// PrometheusHandler returns the Prometheus metrics handler.
func (m *FactoryMiddleware) PrometheusHandler() http.Handler {
	return m.prometheusHandler
}

// CreateMiddleware factory function for telemetry middleware
func CreateMiddleware(config *types.MiddlewareConfig, runner types.MiddlewareRunner) error {
	var params FactoryMiddlewareParams
	if err := json.Unmarshal(config.Parameters, &params); err != nil {
		return fmt.Errorf("failed to unmarshal telemetry middleware parameters: %w", err)
	}

	if params.Config == nil {
		return fmt.Errorf("telemetry config is required")
	}

	provider, err := NewProvider(context.Background(), *params.Config)
	if err != nil {
		return fmt.Errorf("failed to create telemetry provider: %w", err)
	}

	middleware := provider.Middleware(params.ServerName, params.Transport)

	var prometheusHandler http.Handler
	if params.Config.EnablePrometheusMetricsPath {
		prometheusHandler = provider.PrometheusHandler()
	}

	telemetryMw := &FactoryMiddleware{
		provider:          provider,
		middleware:        middleware,
		prometheusHandler: prometheusHandler,
	}

	// Add middleware to runner
	runner.AddMiddleware(config.Type, telemetryMw)

	// Set Prometheus handler if enabled. The runner serves it on a dedicated
	// diagnostics listener and logs the resolved address there, so no port is
	// logged here — it is not the application port.
	if prometheusHandler != nil {
		runner.SetPrometheusHandler(prometheusHandler)
	}

	return nil
}
