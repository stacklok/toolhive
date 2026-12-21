// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package httpsse provides an HTTP proxy implementation for Server-Sent Events (SSE)
// used in communication between the client and MCP server.
package httpsse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/bodylimit"
	"github.com/stacklok/toolhive/pkg/diagnostics"
	"github.com/stacklok/toolhive/pkg/healthcheck"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/proxy/socket"
	"github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/transport/ssecommon"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// defaultReadTimeout bounds reading the entire request (headers + body) on the
// proxy http.Server, mitigating slow-upload connection exhaustion. It does not
// affect SSE responses, which stream on the response side. Matches the vMCP
// server default. WriteTimeout is intentionally not set: it would sever
// long-lived SSE response streams, and the request-read side (the DoS vector) is
// already bounded by ReadTimeout.
const defaultReadTimeout = 30 * time.Second

// Proxy defines the interface for proxying messages between clients and destinations.
type Proxy interface {
	// Start starts the proxy.
	Start(ctx context.Context) error

	// Stop stops the proxy.
	Stop(ctx context.Context) error

	// GetMessageChannel returns the channel for messages to/from the destination.
	GetMessageChannel() chan jsonrpc2.Message

	// GetResponseChannel returns the channel for receiving messages from the destination.
	GetResponseChannel() <-chan jsonrpc2.Message

	// SendMessageToDestination sends a message to the destination.
	SendMessageToDestination(msg jsonrpc2.Message) error

	// ForwardResponseToClients delivers a message from the destination to the
	// client session(s) it belongs to. Implementations must never deliver a
	// message to a session that did not originate it.
	ForwardResponseToClients(ctx context.Context, msg jsonrpc2.Message) error

	// SendResponseMessage sends a message to the response channel.
	SendResponseMessage(msg jsonrpc2.Message) error
}

// HTTPSSEProxy encapsulates the HTTP proxy functionality for SSE transports.
// It provides SSE endpoints and JSON-RPC message handling.
//
//nolint:revive // Intentionally named HTTPSSEProxy despite package name
type HTTPSSEProxy struct {
	// Basic configuration
	host              string
	port              int
	middlewares       []types.NamedMiddleware
	trustProxyHeaders bool

	// HTTP server
	server     *http.Server
	shutdownCh chan struct{}

	// Optional Prometheus metrics handler
	prometheusHandler http.Handler

	// Session manager for SSE clients
	sessionManager *session.Manager

	// sessionTTL is the resolved inactivity timeout for the session manager.
	// Defaults to session.DefaultSessionTTL; overridable via WithSessionTTL.
	sessionTTL time.Duration

	// readTimeout is the resolved http.Server.ReadTimeout for this proxy.
	// Defaults to defaultReadTimeout; overridable via WithReadTimeout.
	readTimeout time.Duration

	// sessionStorage is the optional custom storage backend for the session manager.
	// When nil, in-memory LocalStorage is used. Set via WithSessionStorage.
	sessionStorage session.Storage

	// authInfoHandler is the optional RFC 9728 OAuth protected resource discovery handler.
	// When nil, /.well-known/ returns a clean JSON 404. Set via WithAuthInfoHandler.
	authInfoHandler http.Handler

	// prefixHandlers contains additional HTTP handlers mounted outside the middleware chain.
	// Keys are URL path prefixes. Set via WithPrefixHandlers.
	prefixHandlers map[string]http.Handler

	// liveSSESessions tracks active SSE connections local to this instance.
	// Keys are clientID strings; values are *session.SSESession.
	// This is separate from sessionManager so that distributed storage backends
	// (e.g. Redis) can be used for session metadata without breaking response
	// routing and notification broadcast, which must reach the live in-memory
	// connection regardless of storage backend.
	liveSSESessions sync.Map

	// warnedKeys records which fail-closed drop or rejection events have
	// already been logged at Warn (see warnOnce). Guarded by warnedMutex.
	warnedKeys  map[string]struct{}
	warnedMutex sync.Mutex

	// Message channel
	messageCh      chan jsonrpc2.Message
	messageHandler http.Handler

	// Health checker
	healthChecker *healthcheck.HealthChecker

	// stopOnce ensures Stop is idempotent even when called concurrently.
	stopOnce sync.Once
}

// Option configures an HTTPSSEProxy.
type Option func(*HTTPSSEProxy)

// WithSessionStorage injects a custom storage backend into the session manager.
// When not provided, the proxy uses in-memory LocalStorage (single-replica default).
// Provide a Redis-backed storage for multi-replica deployments so all replicas
// share the same session store.
//
// Architectural note: HTTPSSEProxy is used by StdioTransport for stdio-backed MCP
// servers. Response routing (ForwardResponseToClients) and POST handling are both local
// to the instance holding the live SSE connection, so Redis storage enables
// cross-replica session metadata sharing but does NOT solve cross-replica message
// delivery — a POST accepted on replica B won't reach a client whose SSE connection
// is on replica A. Callers must ensure an external load balancer provides session
// affinity (sticky sessions) when using distributed storage with this proxy.
//
// Prefer Streamable HTTP (ProxyModeStreamableHTTP), also supported on StdioTransport,
// which does not have this affinity constraint.
//
// Note: response routing and graceful disconnect use a separate in-memory liveSSESessions
// registry, not the session manager, so any Storage implementation is safe to inject here.
func WithSessionStorage(storage session.Storage) Option {
	return func(p *HTTPSSEProxy) {
		if storage == nil {
			return
		}
		p.sessionStorage = storage
	}
}

// WithSessionTTL overrides the session inactivity timeout used by this proxy.
// Zero or negative values are ignored so the constructor's default is preserved.
func WithSessionTTL(ttl time.Duration) Option {
	return func(p *HTTPSSEProxy) {
		if ttl <= 0 {
			return
		}
		p.sessionTTL = ttl
	}
}

// WithReadTimeout overrides http.Server.ReadTimeout for this proxy, which bounds
// reading the entire request (headers + body). Zero or negative values are
// ignored so the constructor's default (defaultReadTimeout) is preserved.
func WithReadTimeout(d time.Duration) Option {
	return func(p *HTTPSSEProxy) {
		if d <= 0 {
			return
		}
		p.readTimeout = d
	}
}

// WithAuthInfoHandler sets the RFC 9728 OAuth protected resource discovery handler.
// When nil (the default), requests to /.well-known/ return a clean JSON 404.
func WithAuthInfoHandler(h http.Handler) Option {
	return func(p *HTTPSSEProxy) {
		p.authInfoHandler = h
	}
}

// WithPrefixHandlers sets additional HTTP handlers that are mounted outside the
// middleware chain, keyed by URL path prefix.
func WithPrefixHandlers(handlers map[string]http.Handler) Option {
	return func(p *HTTPSSEProxy) {
		p.prefixHandlers = maps.Clone(handlers)
	}
}

// NewHTTPSSEProxy creates a new HTTP SSE proxy for transports.
func NewHTTPSSEProxy(
	host string,
	port int,
	trustProxyHeaders bool,
	prometheusHandler http.Handler,
	middlewares []types.NamedMiddleware,
	opts ...Option,
) *HTTPSSEProxy {
	proxy := &HTTPSSEProxy{
		middlewares:       middlewares,
		host:              host,
		port:              port,
		trustProxyHeaders: trustProxyHeaders,
		shutdownCh:        make(chan struct{}),
		messageCh:         make(chan jsonrpc2.Message, 100),
		sessionTTL:        session.DefaultSessionTTL,
		readTimeout:       defaultReadTimeout,
		warnedKeys:        make(map[string]struct{}),
		prometheusHandler: prometheusHandler,
	}

	for _, opt := range opts {
		opt(proxy)
	}

	// Construct the session manager once, after options have resolved sessionTTL and sessionStorage.
	sseFactory := func(id string) session.Session { return session.NewSSESession(id) }
	if proxy.sessionStorage != nil {
		proxy.sessionManager = session.NewManagerWithStorage(proxy.sessionTTL, sseFactory, proxy.sessionStorage)
	} else {
		proxy.sessionManager = session.NewManager(proxy.sessionTTL, sseFactory)
	}

	ownership, err := sessionbinding.NewMiddleware(
		func(r *http.Request) (string, error) { return sessionbinding.RequestID(r, "session_id") },
		proxy.sessionManager.LookupOwner,
		func(w http.ResponseWriter, _ *http.Request, err error) {
			sessionbinding.WriteOwnershipError(w, nil, err)
		},
	)
	if err != nil {
		panic(err) // All required callbacks above are constructor invariants.
	}
	proxy.messageHandler = ownership(http.HandlerFunc(proxy.handleOwnedPostRequest))

	// Create MCP pinger and health checker
	mcpPinger := NewMCPPinger(proxy)
	proxy.healthChecker = healthcheck.NewHealthChecker("stdio", mcpPinger)

	return proxy
}

// applyMiddlewares applies a chain of middlewares to a handler
func applyMiddlewares(handler http.Handler, middlewares ...types.NamedMiddleware) http.Handler {
	// Apply middleware chain in reverse order (last middleware is applied first)
	for i := len(middlewares) - 1; i >= 0; i-- {
		handler = middlewares[i].Function(handler)
	}
	return handler
}

// Start starts the HTTP SSE proxy.
func (p *HTTPSSEProxy) Start(_ context.Context) error {
	// Create a new HTTP server
	mux := http.NewServeMux()

	// Mount prefix handlers (e.g. embedded auth server routes) outside the middleware chain.
	// RFC 9728 requires discovery endpoints to be reachable without authentication.
	for prefix, h := range p.prefixHandlers {
		mux.Handle(prefix, h)
		slog.Debug("mounted prefix handler", "prefix", prefix)
	}

	// Mount RFC 9728 OAuth protected resource discovery endpoint (no middlewares).
	// Always register so OAuth discovery gets a clean JSON 404 when auth is off.
	wellKnownHandler := auth.NewWellKnownHandler(p.authInfoHandler)
	mux.Handle("/.well-known/", wellKnownHandler)
	if p.authInfoHandler != nil {
		slog.Debug("rfc 9728 OAuth discovery endpoint enabled at /.well-known/oauth-protected-resource")
	}

	// Add handlers for SSE and JSON-RPC with middlewares
	// At some point we should add support for Streamable HTTP transport here
	// https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#streamable-http
	// The SSE endpoint serves a long-lived GET stream. No http.Server.WriteTimeout
	// is set on this proxy, so the stream is not bounded on the write side; the
	// request-read phase is bounded by ReadTimeout.
	mcpEndpoints := http.NewServeMux()
	mcpEndpoints.HandleFunc(ssecommon.HTTPSSEEndpoint, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p.handleSSEConnection(w, r)
	})
	mcpEndpoints.HandleFunc(ssecommon.HTTPMessagesEndpoint, p.handlePostRequest)

	// The middleware chain is built once and serves both endpoints, so a stateful
	// middleware sees the stream and the messages of a client through the same
	// instance. The authorization middleware, for one, learns tool annotations
	// from a tools/list answer on the stream and applies them to tools/call
	// requests posted to the messages endpoint.
	//
	// The mark tells the parser and the shared-credential middleware to leave
	// events/subscribe and events/unsubscribe to handleOwnedPostRequest: a
	// refusal written as the POST body would never reach a legacy SSE client,
	// which reads every response from its stream.
	chain := applyMiddlewares(mcpEndpoints, p.middlewares...)
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chain.ServeHTTP(w, r.WithContext(mcp.WithEventsWebhookRefusalByTransport(r.Context())))
	})
	mux.Handle(ssecommon.HTTPSSEEndpoint, mcpHandler)
	mux.Handle(ssecommon.HTTPMessagesEndpoint, mcpHandler)

	// Add health check endpoint with MCP status (no middlewares)
	mux.Handle("/health", p.healthChecker)

	// Add Prometheus metrics endpoint if handler is provided (no middlewares),
	// otherwise return 404 so /metrics is not proxied to the backend. The runner
	// serves metrics on a separate diagnostics listener instead (see
	// pkg/diagnostics) so access can be restricted by port rather than by HTTP
	// path.
	if p.prometheusHandler != nil {
		mux.Handle("/metrics", p.prometheusHandler)
		slog.Debug("prometheus metrics endpoint enabled at /metrics")
	} else {
		mux.Handle(diagnostics.MetricsPath, diagnostics.NotServedHereHandler())
	}

	// Create a listener to get the actual port when using port 0
	// Use ListenConfig with SO_REUSEADDR to allow port reuse after unclean shutdown
	addr := fmt.Sprintf("%s:%d", p.host, p.port)
	lc := socket.ListenConfig()
	listener, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to create listener: %w", err)
	}

	// Update the server address with the actual address
	actualAddr := listener.Addr().String()

	// Create the server
	p.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second, // Prevent Slowloris attacks
		ReadTimeout:       p.readTimeout,    // Bound slow body uploads
	}

	// Store the actual address
	p.server.Addr = actualAddr

	// Start the server in a goroutine
	go func() {
		// Parse the actual port for logging
		_, portStr, _ := net.SplitHostPort(actualAddr)
		actualPort, _ := strconv.Atoi(portStr)

		slog.Debug("http proxy started", "port", actualPort)
		//nolint:gosec // G706: logging configured SSE and JSON-RPC endpoint addresses
		slog.Debug("sse endpoint",
			"url", fmt.Sprintf("http://%s%s", actualAddr, ssecommon.HTTPSSEEndpoint))
		//nolint:gosec // G706: logging configured JSON-RPC endpoint address
		slog.Debug("json-RPC endpoint",
			"url", fmt.Sprintf("http://%s%s", actualAddr, ssecommon.HTTPMessagesEndpoint))

		if err := p.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http server error", "error", err)
		}
	}()

	// Give the server a moment to start
	time.Sleep(10 * time.Millisecond)

	return nil
}

// Stop stops the HTTP SSE proxy. It is safe to call Stop more than once or
// concurrently; only the first call performs the shutdown sequence.
func (p *HTTPSSEProxy) Stop(ctx context.Context) error {
	var stopErr error
	p.stopOnce.Do(func() {
		// Signal shutdown to SSE handlers waiting on shutdownCh.
		close(p.shutdownCh)

		// Disconnect all active SSE connections.
		p.liveSSESessions.Range(func(_, value interface{}) bool {
			if sess, ok := value.(*session.SSESession); ok {
				sess.Disconnect()
			}
			return true
		})

		// Stop the session manager last: terminates the cleanup goroutine and
		// closes any underlying storage connections (e.g. Redis client).
		// Deferred so it always runs even if server.Shutdown returns an error.
		defer func() {
			if p.sessionManager != nil {
				if err := p.sessionManager.Stop(); err != nil {
					slog.Error("failed to stop session manager", "error", err)
				}
			}
		}()

		// Drain active HTTP connections before tearing down storage. This ensures
		// that removeClient calls (triggered by SSE handler cancellation) can still
		// reach sessionManager.Delete without hitting a closed storage backend.
		if p.server != nil {
			if err := p.server.Shutdown(ctx); err != nil {
				stopErr = err
				return
			}
		}
	})
	return stopErr
}

// IsRunning checks if the proxy is running.
func (p *HTTPSSEProxy) IsRunning() (bool, error) {
	select {
	case <-p.shutdownCh:
		return false, nil
	default:
		return true, nil
	}
}

// GetMessageChannel returns the channel for messages to/from the destination.
func (p *HTTPSSEProxy) GetMessageChannel() chan jsonrpc2.Message {
	return p.messageCh
}

// SendMessageToDestination sends a message to the destination via the message channel.
func (p *HTTPSSEProxy) SendMessageToDestination(msg jsonrpc2.Message) error {
	select {
	case p.messageCh <- msg:
		// Message sent successfully
		return nil
	default:
		// Channel is full or closed
		return fmt.Errorf("failed to send message to destination")
	}
}

// ForwardResponseToClients routes one message from the shared backend to the
// SSE session(s) it belongs to. Every message the backend emits arrives here
// untagged, so delivery is decided by JSON-RPC shape (see routing.go):
//   - a *jsonrpc2.Response goes only to the session encoded in its routed ID,
//     with the client's original ID restored (routeResponse);
//   - a notification is broadcast if it is global, otherwise dropped
//     (routeNotification);
//   - a server-initiated ping is answered (answerBackendPing); any other
//     server-initiated request is rejected back to the backend
//     (rejectServerRequest).
//
// It never delivers a message to a session that did not originate it.
func (p *HTTPSSEProxy) ForwardResponseToClients(_ context.Context, msg jsonrpc2.Message) error {
	switch m := msg.(type) {
	case *jsonrpc2.Response:
		return p.routeResponse(m)
	case *jsonrpc2.Request:
		if !m.ID.IsValid() {
			return p.routeNotification(m)
		}
		if m.Method == methodPing {
			return p.answerBackendPing(m)
		}
		return p.rejectServerRequest(m)
	default:
		slog.Warn("dropping backend message of unknown JSON-RPC type", "type", fmt.Sprintf("%T", msg))
		return nil
	}
}

// handleSSEConnection handles an SSE connection.
func (p *HTTPSSEProxy) handleSSEConnection(w http.ResponseWriter, r *http.Request) {
	// Set headers for SSE
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	// CORS headers deliberately omitted: the origin middleware
	// (pkg/transport/middleware/origin) enforces Origin validation per
	// MCP 2025-11-25 §"Security Warning". Reflecting Origin or emitting
	// `*` here would bypass that protection.

	// Create a unique client ID
	clientID := uuid.New().String()

	// Create a channel for sending messages to this client
	messageCh := make(chan string, 100)

	// Create SSE client info
	clientInfo := &ssecommon.SSEClient{
		MessageCh: messageCh,
		CreatedAt: time.Now(),
	}

	// Create and register the SSE session
	sseSession := session.NewSSESessionWithClient(clientID, clientInfo)
	if err := sessionbinding.BindOwner(r.Context(), sseSession); err != nil {
		http.Error(w, "Invalid identity", http.StatusUnauthorized)
		return
	}
	if err := p.sessionManager.AddSession(sseSession); err != nil {
		slog.Error("failed to add SSE session", "error", err)
		http.Error(w, "Failed to create session", http.StatusServiceUnavailable)
		return
	}
	p.liveSSESessions.Store(clientID, sseSession)

	// Create a flusher for SSE
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	// Build and send the endpoint event
	endpointURL := p.buildEndpointURL(r, clientID)
	endpointMsg := ssecommon.NewSSEMessage("endpoint", endpointURL)

	// Send the initial event
	if _, err := fmt.Fprint(w, endpointMsg.ToSSEString()); err != nil { //nolint:gosec // G705: SSE data from internal MCP protocol
		slog.Debug("failed to write endpoint message", "error", err)
		return
	}
	flusher.Flush()

	// Create a context that is canceled when the client disconnects
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Start keep-alive ticker
	keepAliveTicker := time.NewTicker(30 * time.Second)
	defer keepAliveTicker.Stop()

	// Create a goroutine to monitor for client disconnection
	go func() {
		<-ctx.Done()
		p.removeClient(clientID)
		slog.Debug("client disconnected", "client_id", clientID)
	}()

	// Send messages to the client
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-messageCh:
			if !ok {
				return
			}
			if _, err := fmt.Fprint(w, msg); err != nil {
				slog.Debug("failed to write message", "error", err)
				return
			}
			flusher.Flush()
		case <-keepAliveTicker.C:
			// Refresh session TTL while the SSE socket is open so the cleanup
			// goroutine does not evict clients that haven't sent a POST recently.
			p.sessionManager.Get(clientID)
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				slog.Debug("failed to write keep-alive", "error", err)
				return
			}
			flusher.Flush()
		}
	}
}

// handlePostRequest handles a POST request with a JSON-RPC message.
func (p *HTTPSSEProxy) handlePostRequest(w http.ResponseWriter, r *http.Request) {
	// Only accept POST requests
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract session ID from query parameters
	query := r.URL.Query()
	sessionID := query.Get("session_id")
	if sessionID == "" {
		http.Error(w, "session_id is required", http.StatusBadRequest)
		return
	}

	p.messageHandler.ServeHTTP(w, r)
}

// handleOwnedPostRequest runs only after authentication and ownership middleware.
func (p *HTTPSSEProxy) handleOwnedPostRequest(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session_id")

	// Verify the live SSE connection for this session is held by this instance.
	// With a distributed storage backend (e.g. Redis), sessionManager.Get succeeds
	// on any replica, but response delivery only reaches the live connection held
	// by this instance. Rejecting
	// here with 503 surfaces the affinity failure explicitly instead of silently
	// dropping the response after forwarding to the backend.
	if _, local := p.liveSSESessions.Load(sessionID); !local {
		http.Error(w, "SSE connection not held by this instance", http.StatusServiceUnavailable)
		return
	}

	// Read the request body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		// A body that exceeds the configured limit without a Content-Length
		// (e.g. chunked) trips http.MaxBytesReader here rather than at the
		// early Content-Length check. Surface it as 413, not 500.
		if bodylimit.IsRequestTooLarge(err) {
			slog.Warn("rejected unreadable MCP request body", "reason", "body_too_large")
			http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		slog.Warn("rejected unreadable MCP request body", "reason", "read_error")
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Parse the JSON-RPC message
	msg, err := mcp.DecodeMessage(body)
	if err != nil {
		mcp.WriteClassificationError(w, nil, err)
		return
	}

	slog.Debug("received JSON-RPC message", "type", fmt.Sprintf("%T", msg))

	// Tag each call's wire ID with the session that issued it, so the shared
	// backend's echoed response can be routed back to this session alone (see
	// routing.go). sessionID is the same value the ownership middleware just
	// validated for this request. Shared admission preserves exact numeric IDs.
	// A notifications/cancelled names its target request by id in params, so
	// that id is rewritten the same way; other notifications pass through
	// unchanged. A *jsonrpc2.Response from a client is refused: the proxy
	// answers or rejects every server-initiated request itself before any
	// client sees it, so a client response can only be an attempt to answer
	// backend work on behalf of some other session.
	switch m := msg.(type) {
	case *jsonrpc2.Response:
		http.Error(w, "JSON-RPC responses from clients are not accepted by the SSE proxy", http.StatusBadRequest)
		return
	case *jsonrpc2.Request:
		switch {
		case mcp.IsEventsWebhookMethod(m.Method):
			p.refuseEventsRequest(r.Context(), w, sessionID, m, mcp.EncodeJSONRPCError(mcp.EventsWebhookRefusal(m.ID)))
			return
		case m.Method == methodEventsStream:
			p.refuseEventsRequest(r.Context(), w, sessionID, m, mcp.EventsPushUnsupported(m.ID))
			return
		case m.ID.IsValid():
			routed, err := encodeRoutedID(sessionID, m.ID)
			if err != nil {
				http.Error(w, fmt.Sprintf("Unsupported JSON-RPC id: %v", err), http.StatusBadRequest)
				return
			}
			msg = &jsonrpc2.Request{ID: jsonrpc2.StringID(routed), Method: m.Method, Params: m.Params}
		case m.Method == methodCancelled:
			rewritten, err := rewriteCancelledRequestID(sessionID, m)
			if err != nil {
				http.Error(w, fmt.Sprintf("Unsupported JSON-RPC id: %v", err), http.StatusBadRequest)
				return
			}
			msg = rewritten
		}
	}

	// Send the message to the destination
	if err := p.SendMessageToDestination(msg); err != nil {
		http.Error(w, "Failed to send message to destination", http.StatusInternalServerError)
		return
	}

	// Return a success response
	w.WriteHeader(http.StatusAccepted)
	if _, err := w.Write([]byte("Accepted")); err != nil {
		slog.Warn("failed to write response", "error", err)
	}
}

// refuseEventsRequest answers an MCP Events request with the JSON-RPC error
// body instead of forwarding it. Two requests are refused on this proxy:
//   - events/subscribe and events/unsubscribe get mcp.EventsWebhookRefusal,
//     because a stdio server never sees who the caller is;
//   - events/stream gets mcp.EventsPushUnsupported, because routeNotification
//     drops every notifications/events/* (the shared backend cannot say which
//     session one belongs to), so the stream would stay open on the backend
//     and deliver nothing. The client falls back to events/poll.
//
// A request gets the refusal on its session's SSE stream, where every response
// travels on this transport, and the POST gets 202 as if it had been
// forwarded, or 503 when the refusal could not be queued there, so the client
// does not wait for an answer that was never sent. The method sent as a
// notification gets HTTP 400.
func (p *HTTPSSEProxy) refuseEventsRequest(
	ctx context.Context, w http.ResponseWriter, sessionID string, req *jsonrpc2.Request, body []byte,
) {
	slog.Debug("refused an events request on a stdio workload", "method", req.Method)
	reason := mcp.DenialReasonEventsPushUnsupported
	if mcp.IsEventsWebhookMethod(req.Method) {
		reason = mcp.DenialReasonEventsWebhookRefused
	}
	mcp.MarkDenied(ctx, reason)
	if !req.ID.IsValid() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(body)
		return
	}
	sess, live := p.liveSession(sessionID)
	if !live {
		http.Error(w, "SSE connection not held by this instance", http.StatusServiceUnavailable)
		return
	}
	if err := sess.SendMessage(ssecommon.NewSSEMessage("message", string(body)).ToSSEString()); err != nil {
		slog.Debug("failed to deliver events refusal", "session_id", sessionID, "error", err)
		http.Error(w, "Failed to queue the refusal on the event stream", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	if _, err := w.Write([]byte("Accepted")); err != nil {
		slog.Warn("failed to write response", "error", err)
	}
}

// sendSSEEvent broadcasts one SSE event to every live client. It is reserved
// for global notifications with no session-specific payload (see
// routeNotification); responses are delivered to a single session by
// routeResponse and must never pass through here.
func (p *HTTPSSEProxy) sendSSEEvent(msg *ssecommon.SSEMessage) error {
	// Convert the message to an SSE-formatted string
	sseString := msg.ToSSEString()

	// Iterate through all live SSE connections and deliver the event
	p.liveSSESessions.Range(func(key, value interface{}) bool {
		clientID, ok := key.(string)
		if !ok {
			return true // Continue iteration
		}

		sseSession, ok := value.(*session.SSESession)
		if !ok {
			return true // Continue iteration
		}

		// Try to send the message
		if err := sseSession.SendMessage(sseString); err != nil {
			// Log the error but continue sending to other clients
			switch {
			case errors.Is(err, session.ErrSessionDisconnected):
				slog.Debug("client is disconnected, skipping message", "client_id", clientID)
			case errors.Is(err, session.ErrMessageChannelFull):
				slog.Debug("client channel full, skipping message", "client_id", clientID)
			}
		}

		return true // Continue iteration
	})

	return nil
}

// removeClient removes a client and closes its channel.
// liveSSESessions.LoadAndDelete is atomic, so concurrent calls for the same
// clientID are safe: only one will find the entry and call Disconnect.
func (p *HTTPSSEProxy) removeClient(clientID string) {
	// Disconnect the live session directly from liveSSESessions. With a
	// distributed storage backend (e.g. Redis), sessionManager.Get returns a
	// freshly-deserialized SSESession with a different MessageCh than the
	// actual live connection, so calling Disconnect() on it would close the
	// wrong channel and leave the real connection undrained.
	if val, ok := p.liveSSESessions.LoadAndDelete(clientID); ok {
		if sseSession, ok := val.(*session.SSESession); ok {
			sseSession.Disconnect()
		}
	}

	// Remove the session from the manager
	if err := p.sessionManager.Delete(clientID); err != nil {
		slog.Debug("failed to delete session", "client_id", clientID, "error", err)
	}
}

// buildEndpointURL constructs the endpoint URL from request headers and proxy configuration.
func (p *HTTPSSEProxy) buildEndpointURL(r *http.Request, clientID string) string {
	host := r.Host
	prefix := ""

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwardedProto := r.Header.Get("X-Forwarded-Proto"); forwardedProto != "" {
		scheme = forwardedProto
	}

	// Handle X-Forwarded headers from reverse proxies only if trusted
	if p.trustProxyHeaders {
		if forwardedHost := r.Header.Get("X-Forwarded-Host"); forwardedHost != "" {
			host = forwardedHost
			if forwardedPort := r.Header.Get("X-Forwarded-Port"); forwardedPort != "" {
				// Strip any existing port from host before adding the forwarded port
				if hostOnly, _, err := net.SplitHostPort(host); err == nil {
					host = hostOnly
				}
				host = net.JoinHostPort(host, forwardedPort)
			}
		}

		prefix = r.Header.Get("X-Forwarded-Prefix")
	}

	// Strip the SSE endpoint suffix from prefix if present, since we'll add the full messages path
	prefix = stripSSEEndpointSuffix(prefix)

	u := &url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   path.Join(prefix, ssecommon.HTTPMessagesEndpoint),
	}
	q := u.Query()
	q.Set("session_id", clientID)
	u.RawQuery = q.Encode()

	return u.String()
}

// stripSSEEndpointSuffix removes the SSE endpoint suffix from a path prefix if present.
func stripSSEEndpointSuffix(prefix string) string {
	sseEndpointLen := len(ssecommon.HTTPSSEEndpoint)
	if len(prefix) < sseEndpointLen {
		return prefix
	}

	// Check if the prefix ends with the SSE endpoint
	suffixStart := len(prefix) - sseEndpointLen
	if prefix[suffixStart:] == ssecommon.HTTPSSEEndpoint {
		return prefix[:suffixStart]
	}

	return prefix
}
