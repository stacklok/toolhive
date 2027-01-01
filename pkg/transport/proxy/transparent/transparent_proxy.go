// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package transparent provides a transparent HTTP proxy implementation
// that forwards requests to a destination without modifying them.
package transparent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/bodylimit"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/diagnostics"
	"github.com/stacklok/toolhive/pkg/healthcheck"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/transport/proxy/socket"
	"github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// TransparentProxy implements the Proxy interface as a transparent HTTP proxy
// that forwards requests to a destination.
// It's used by the SSE transport to forward requests to the container's HTTP server.
//
//nolint:revive // Intentionally named TransparentProxy despite package name
type TransparentProxy struct {
	// Basic configuration
	host      string
	port      int
	targetURI string

	// HTTP server
	server *http.Server

	// Middleware chain
	middlewares []types.NamedMiddleware

	// Mutex for protecting shared state
	mutex sync.Mutex

	// Track if Stop() has been called
	stopped bool

	// Shutdown channel
	shutdownCh chan struct{}

	// Health checker
	healthChecker *healthcheck.HealthChecker

	// Optional Prometheus metrics handler
	prometheusHandler http.Handler

	// Optional auth info handler
	authInfoHandler http.Handler

	// prefixHandlers is a map of path prefixes to HTTP handlers
	// mounted before the catch-all proxy handler
	prefixHandlers map[string]http.Handler

	// Sessions for tracking state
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

	// If mcp server has been initialized (atomic access)
	isServerInitialized atomic.Bool

	// Listener for the HTTP server
	listener net.Listener

	// Whether the target URI is remote
	isRemote bool

	// Transport type (sse, streamable-http)
	transportType string

	// stateless indicates the server is POST-only (no SSE/GET support)
	stateless bool

	// stripConsentCookie prevents remembered-consent cookies (__Host-thv_consent_*) from reaching the backend.
	stripConsentCookie bool

	// ingressToken is sent in runtime.IngressTokenHeader on every request to
	// the target (see WithIngressToken). Never log it.
	ingressToken string

	// transport is the round tripper for all upstream requests (proxied traffic
	// and health-check pings). Initialized once in NewTransparentProxyWithOptions
	// so each proxy owns an isolated connection pool when http.DefaultTransport
	// is a standard *http.Transport.
	transport http.RoundTripper

	// ownedTransport is the proxy-owned *http.Transport backing transport (nil
	// when reusing an embedder's custom http.DefaultTransport wrapper). Drained
	// in Stop() after the HTTP server has finished shutting down.
	ownedTransport *http.Transport

	// Callback when the health check failure threshold is reached
	onHealthCheckFailed types.HealthCheckFailedCallback

	// Callback when a remote server passes a health check after onHealthCheckFailed fired;
	// called again on later passing checks until it returns nil
	onHealthCheckRecovered types.HealthCheckRecoveredCallback

	// Callback when 401 Unauthorized response is received (for bearer token authentication)
	onUnauthorizedResponse types.UnauthorizedResponseCallback

	// Response processor for transport-specific logic
	responseProcessor ResponseProcessor

	// Deprecated: SSE endpoint URL rewriting configuration (moved to SSEResponseProcessor)
	// endpointPrefix is an explicit prefix to prepend to SSE endpoint URLs
	endpointPrefix string

	// remoteBasePath is the path prefix from the remote URL that must be prepended
	// to incoming request paths before forwarding. For example, if the remote URL is
	// https://mcp.asana.com/v2/mcp and a client sends to /mcp, the proxy must
	// forward to /v2/mcp. Without this, the path prefix is lost because the target
	// URI only contains the scheme and host.
	remoteBasePath string

	// remoteRawQuery holds the raw query string from the remote URL (e.g.,
	// "toolsets=core,alerting" from "https://mcp.example.com/mcp?toolsets=core,alerting").
	// When set, it is merged into every outbound request so query parameters
	// from the original registration URL are never silently dropped.
	remoteRawQuery string

	// Deprecated: trustProxyHeaders indicates whether to trust X-Forwarded-* headers (moved to SSEResponseProcessor)
	trustProxyHeaders bool

	// Health check interval (default: 10 seconds)
	healthCheckInterval time.Duration

	// Health check retry delay (default: 5 seconds)
	healthCheckRetryDelay time.Duration

	// Health check ping timeout (default: 5 seconds)
	healthCheckPingTimeout time.Duration

	// Health check failure threshold: consecutive failures before a local proxy shuts
	// down or a remote one is reported unhealthy (default: 5)
	healthCheckFailureThreshold int

	// Shutdown timeout for graceful HTTP server shutdown (default: 30 seconds)
	shutdownTimeout time.Duration
}

const (
	// DefaultHealthCheckInterval is the default interval for health checks
	DefaultHealthCheckInterval = 10 * time.Second

	// DefaultHealthCheckRetryDelay is the default delay between retry attempts
	DefaultHealthCheckRetryDelay = 5 * time.Second

	// defaultShutdownTimeout is the maximum time to wait for graceful HTTP server
	// shutdown before force-closing connections.
	defaultShutdownTimeout = 30 * time.Second

	// defaultIdleTimeout is the maximum time to wait for the next request on a
	// keep-alive connection. Matches the value used by the vMCP server.
	defaultIdleTimeout = 120 * time.Second

	// defaultReadTimeout bounds reading the entire request (headers + body) on
	// the proxy http.Server, mitigating slow-upload connection exhaustion. It
	// does not affect responses, so streamed backend responses are unaffected.
	// Matches the value used by the vMCP server.
	defaultReadTimeout = 30 * time.Second

	// HealthCheckIntervalEnvVar is the environment variable name for configuring health check interval.
	HealthCheckIntervalEnvVar = "TOOLHIVE_HEALTH_CHECK_INTERVAL"

	// sessionMetadataBackendURL is the session metadata key that stores the backend pod URL.
	// It is written on initialize and read in the Rewrite closure to route follow-up requests
	// to the same backend pod that handled the session's initialize request.
	sessionMetadataBackendURL = "backend_url"

	// sessionMetadataInitBody stores the raw JSON-RPC initialize request body.
	// It is used to transparently re-initialize a backend session when the pod that
	// originally handled initialize has been replaced (new IP or lost in-memory state).
	sessionMetadataInitBody = "init_body"

	// sessionMetadataBackendSID stores the backend's assigned Mcp-Session-Id when it
	// diverges from the client-facing session ID after a transparent re-initialization.
	// tracingTransport.RoundTrip rewrites the outbound Mcp-Session-Id header to this
	// value so the backend sees its own session ID while the client keeps its original one.
	sessionMetadataBackendSID = "backend_sid"

	// sessionMetadataEndpointPath stores the normalized MCP endpoint path the session
	// was initialized on (or the message endpoint path for legacy SSE).
	sessionMetadataEndpointPath = "endpoint_path"

	// sessionMetadataStreamPath stores the normalized GET stream path for a legacy
	// SSE session when it differs from sessionMetadataEndpointPath.
	sessionMetadataStreamPath = "stream_path"

	// sessionMetadataInitURI stores the request URI (path + query) of the original
	// initialize request so transparent recovery replays the same endpoint and query.
	sessionMetadataInitURI = "init_uri"

	// sessionMetadataInitHeaders stores a JSON-encoded allowlist of headers from the
	// original initialize request for replay during transparent recovery.
	sessionMetadataInitHeaders = "init_headers"

	// HealthCheckPingTimeoutEnvVar is the environment variable name for configuring health check ping timeout.
	HealthCheckPingTimeoutEnvVar = "TOOLHIVE_HEALTH_CHECK_PING_TIMEOUT"

	// HealthCheckRetryDelayEnvVar is the environment variable name for configuring health check retry delay.
	HealthCheckRetryDelayEnvVar = "TOOLHIVE_HEALTH_CHECK_RETRY_DELAY"

	// HealthCheckFailureThresholdEnvVar is the environment variable name for configuring
	// the number of consecutive health check failures before a local proxy shuts down
	// or a remote one is reported unhealthy.
	HealthCheckFailureThresholdEnvVar = "TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD"

	// DefaultHealthCheckFailureThreshold is the default number of consecutive health check
	// failures before a local proxy initiates shutdown or a remote one is reported unhealthy.
	DefaultHealthCheckFailureThreshold = 5

	// maxRedirects is the maximum number of HTTP redirects to follow when
	// forwarding requests to a remote MCP server. Uses the same limit as
	// http.Client (10), but unlike http.Client the HTTP method is always
	// preserved (POST never becomes GET) because MCP uses JSON-RPC over POST.
	maxRedirects = 10
)

// Option is a functional option for configuring TransparentProxy
type Option func(*TransparentProxy)

// WithRemoteBasePath sets the base path prefix from the remote URL.
// When set, incoming request paths are rewritten to include this prefix
// before forwarding to the remote server.
func WithRemoteBasePath(basePath string) Option {
	return func(p *TransparentProxy) {
		p.remoteBasePath = basePath
	}
}

// WithRemoteRawQuery sets the raw query string from the remote URL.
// When set, these query parameters are merged into every outbound request,
// ensuring query parameters from the original registration URL are always forwarded.
// Ignores empty strings; default (no query forwarding) will be used.
func WithRemoteRawQuery(rawQuery string) Option {
	return func(p *TransparentProxy) {
		if rawQuery != "" {
			p.remoteRawQuery = rawQuery
		}
	}
}

// WithStripConsentCookie removes the embedded auth server's remembered-consent
// cookie family (__Host-thv_consent_*) from outbound backend requests, not all
// auth server browser cookies. Enable only when that server is mounted.
func WithStripConsentCookie() Option {
	return func(p *TransparentProxy) {
		p.stripConsentCookie = true
	}
}

// WithIngressToken makes the proxy send token in runtime.IngressTokenHeader on
// every request to the target, including health checks and session
// re-initialization. The ingress proxy of a network-isolated workload refuses
// requests without it, so only this proxy runner can use the ingress.
func WithIngressToken(token string) Option {
	return func(p *TransparentProxy) {
		p.ingressToken = token
	}
}

// buildUpstreamTransport creates the round tripper for every request to the
// target, along with the proxy-owned *http.Transport to drain in Stop() (if any).
//
// When an ingress token is set, the transport is a fresh or cloned
// *http.Transport with Proxy cleared so the token never goes through HTTP_PROXY,
// wrapped in ingressTokenTransport.
//
// Without an ingress token, when http.DefaultTransport is a standard
// *http.Transport, it is cloned so each proxy owns an isolated connection pool.
// Sharing http.DefaultTransport allows unrelated CloseIdleConnections calls
// (such as httptest.Server.Close in parallel tests) to close a pooled upstream
// connection right before a bodyless response is delivered, surfacing as a
// spurious 502 Bad Gateway. When an embedder has replaced http.DefaultTransport
// with a custom RoundTripper wrapper, that wrapper is returned unchanged and
// owned is nil so Stop() does not drain it.
func (p *TransparentProxy) buildUpstreamTransport() (http.RoundTripper, *http.Transport) {
	if p.ingressToken != "" {
		base := networking.CloneDefaultTransportWithDialControl(nil)
		base.Proxy = nil
		return &ingressTokenTransport{base: base, token: p.ingressToken}, base
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := dt.Clone()
		return cloned, cloned
	}
	return http.DefaultTransport, nil
}

// upstreamTransport returns the round tripper for every request to the target.
// Proxies created via NewTransparentProxyWithOptions reuse the transport built
// at construction time; zero-value struct literals in tests build one on demand.
func (p *TransparentProxy) upstreamTransport() http.RoundTripper {
	if p.transport != nil {
		return p.transport
	}
	rt, _ := p.buildUpstreamTransport()
	return rt
}

// ingressTokenTransport sets the ingress token header on a copy of each
// request, overwriting any value a client supplied.
type ingressTokenTransport struct {
	base  http.RoundTripper
	token string
}

// RoundTrip implements http.RoundTripper.
func (t *ingressTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Header.Set(runtime.IngressTokenHeader, t.token)
	return t.base.RoundTrip(out)
}

// CloseIdleConnections forwards to the underlying transport so draining the
// proxy's transport reaches its connection pool.
func (t *ingressTokenTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// WithStateless configures the proxy for stateless streamable-HTTP servers.
// In stateless mode, incoming GET, HEAD, and DELETE requests receive 405 Method Not Allowed
// instead of being forwarded, and health checks use POST ping instead of GET.
func WithStateless() Option {
	return func(p *TransparentProxy) {
		p.stateless = true
	}
}

// WithSessionStorage injects a custom storage backend into the session manager.
// When not provided, the proxy uses in-memory LocalStorage (single-replica default).
// Provide a Redis-backed storage for multi-replica deployments so all replicas
// share the same session store.
func WithSessionStorage(storage session.Storage) Option {
	return func(p *TransparentProxy) {
		if storage == nil {
			return
		}
		p.sessionStorage = storage
	}
}

// WithSessionTTL overrides the session inactivity timeout used by this proxy.
// Zero or negative values are ignored so the constructor's default is preserved.
func WithSessionTTL(ttl time.Duration) Option {
	return func(p *TransparentProxy) {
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
	return func(p *TransparentProxy) {
		if d <= 0 {
			return
		}
		p.readTimeout = d
	}
}

// NewTransparentProxy creates a new transparent proxy with optional middlewares.
// The endpointPrefix parameter specifies an explicit prefix to prepend to SSE endpoint URLs.
// The trustProxyHeaders parameter indicates whether to trust X-Forwarded-* headers from reverse proxies.
// The prefixHandlers parameter is a map of path prefixes to HTTP handlers mounted before the catch-all proxy handler.
func NewTransparentProxy(
	host string,
	port int,
	targetURI string,
	prometheusHandler http.Handler,
	authInfoHandler http.Handler,
	prefixHandlers map[string]http.Handler,
	enableHealthCheck bool,
	isRemote bool,
	transportType string,
	onHealthCheckFailed types.HealthCheckFailedCallback,
	onUnauthorizedResponse types.UnauthorizedResponseCallback,
	endpointPrefix string,
	trustProxyHeaders bool,
	middlewares ...types.NamedMiddleware,
) *TransparentProxy {
	return NewTransparentProxyWithOptions(
		host,
		port,
		targetURI,
		prometheusHandler,
		authInfoHandler,
		prefixHandlers,
		enableHealthCheck,
		isRemote,
		transportType,
		onHealthCheckFailed,
		nil, // onHealthCheckRecovered
		onUnauthorizedResponse,
		endpointPrefix,
		trustProxyHeaders,
		middlewares,
	)
}

// getHealthCheckInterval returns the health check interval to use.
// Uses TOOLHIVE_HEALTH_CHECK_INTERVAL environment variable if set and valid,
// otherwise returns the default interval.
func getHealthCheckInterval() time.Duration {
	if val := os.Getenv(HealthCheckIntervalEnvVar); val != "" {
		if d, err := time.ParseDuration(val); err == nil && d > 0 {
			slog.Debug("using custom health check interval", "interval", d)
			return d
		}
		slog.Warn("invalid health check interval, using default",
			"env_var", HealthCheckIntervalEnvVar, "value", val, "default", DefaultHealthCheckInterval)
	}
	return DefaultHealthCheckInterval
}

// getHealthCheckPingTimeout returns the health check ping timeout to use.
// Uses TOOLHIVE_HEALTH_CHECK_PING_TIMEOUT environment variable if set and valid,
// otherwise returns the default timeout.
func getHealthCheckPingTimeout() time.Duration {
	if val := os.Getenv(HealthCheckPingTimeoutEnvVar); val != "" {
		if d, err := time.ParseDuration(val); err == nil && d > 0 {
			slog.Debug("using custom health check ping timeout", "timeout", d)
			return d
		}
		slog.Warn("invalid health check ping timeout, using default",
			"env_var", HealthCheckPingTimeoutEnvVar, "value", val, "default", DefaultPingerTimeout)
	}
	return DefaultPingerTimeout
}

// getHealthCheckRetryDelay returns the health check retry delay to use.
// Uses TOOLHIVE_HEALTH_CHECK_RETRY_DELAY environment variable if set and valid,
// otherwise returns the default delay.
func getHealthCheckRetryDelay() time.Duration {
	if val := os.Getenv(HealthCheckRetryDelayEnvVar); val != "" {
		if d, err := time.ParseDuration(val); err == nil && d > 0 {
			slog.Debug("using custom health check retry delay", "delay", d)
			return d
		}
		slog.Warn("invalid health check retry delay, using default",
			"env_var", HealthCheckRetryDelayEnvVar, "value", val, "default", DefaultHealthCheckRetryDelay)
	}
	return DefaultHealthCheckRetryDelay
}

// getHealthCheckFailureThreshold returns the consecutive failure threshold.
// Uses TOOLHIVE_HEALTH_CHECK_FAILURE_THRESHOLD environment variable if set and valid,
// otherwise returns the default threshold.
func getHealthCheckFailureThreshold() int {
	if val := os.Getenv(HealthCheckFailureThresholdEnvVar); val != "" {
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			slog.Debug("using custom health check failure threshold", "threshold", n)
			return n
		}
		slog.Warn("invalid health check failure threshold, using default",
			"env_var", HealthCheckFailureThresholdEnvVar, "value", val, "default", DefaultHealthCheckFailureThreshold)
	}
	return DefaultHealthCheckFailureThreshold
}

// NewTransparentProxyWithOptions creates a new transparent proxy with optional configuration.
func NewTransparentProxyWithOptions(
	host string,
	port int,
	targetURI string,
	prometheusHandler http.Handler,
	authInfoHandler http.Handler,
	prefixHandlers map[string]http.Handler,
	enableHealthCheck bool,
	isRemote bool,
	transportType string,
	onHealthCheckFailed types.HealthCheckFailedCallback,
	onHealthCheckRecovered types.HealthCheckRecoveredCallback,
	onUnauthorizedResponse types.UnauthorizedResponseCallback,
	endpointPrefix string,
	trustProxyHeaders bool,
	middlewares []types.NamedMiddleware,
	options ...Option,
) *TransparentProxy {
	proxy := &TransparentProxy{
		host:                        host,
		port:                        port,
		targetURI:                   targetURI,
		middlewares:                 middlewares,
		shutdownCh:                  make(chan struct{}),
		prometheusHandler:           prometheusHandler,
		authInfoHandler:             authInfoHandler,
		prefixHandlers:              prefixHandlers,
		sessionTTL:                  session.DefaultSessionTTL,
		readTimeout:                 defaultReadTimeout,
		isRemote:                    isRemote,
		transportType:               transportType,
		onHealthCheckFailed:         onHealthCheckFailed,
		onHealthCheckRecovered:      onHealthCheckRecovered,
		onUnauthorizedResponse:      onUnauthorizedResponse,
		endpointPrefix:              endpointPrefix,
		trustProxyHeaders:           trustProxyHeaders,
		healthCheckInterval:         getHealthCheckInterval(),
		healthCheckRetryDelay:       getHealthCheckRetryDelay(),
		healthCheckPingTimeout:      getHealthCheckPingTimeout(),
		healthCheckFailureThreshold: getHealthCheckFailureThreshold(),
		shutdownTimeout:             defaultShutdownTimeout,
	}

	// Apply options
	for _, opt := range options {
		opt(proxy)
	}

	// Build the upstream transport once after options (such as WithIngressToken)
	// have been applied, so health checks and proxied requests share one pool
	// that Stop() can drain cleanly.
	proxy.transport, proxy.ownedTransport = proxy.buildUpstreamTransport()

	// Construct the session manager once, after options have resolved sessionTTL and sessionStorage.
	proxyFactory := func(id string) session.Session { return session.NewProxySession(id) }
	if proxy.sessionStorage != nil {
		proxy.sessionManager = session.NewManagerWithStorage(proxy.sessionTTL, proxyFactory, proxy.sessionStorage)
	} else {
		proxy.sessionManager = session.NewManager(proxy.sessionTTL, proxyFactory)
	}

	// Create appropriate response processor based on transport type
	proxy.responseProcessor = createResponseProcessor(
		transportType,
		proxy,
		endpointPrefix,
		trustProxyHeaders,
	)

	// Create health checker always for Kubernetes probes
	var mcpPinger healthcheck.MCPPinger
	var healthCheckerOpts []healthcheck.Option
	if enableHealthCheck {
		healthCheckURL := proxy.healthCheckURL()
		if proxy.stateless {
			mcpPinger = newStatelessMCPPinger(healthCheckURL, proxy.healthCheckPingTimeout, proxy.upstreamTransport())
		} else {
			mcpPinger = newMCPPinger(healthCheckURL, proxy.healthCheckPingTimeout, proxy.upstreamTransport())
		}
		// monitorHealth pings the backend on its own schedule, and /health answers
		// from its last result, so a slow backend cannot hold a probe past its timeout.
		healthCheckerOpts = append(healthCheckerOpts, healthcheck.WithLastResult())
	}
	proxy.healthChecker = healthcheck.NewHealthChecker(transportType, mcpPinger, healthCheckerOpts...)

	return proxy
}

// recoverySessionStore is the subset of session.Manager that backendRecovery needs.
type recoverySessionStore interface {
	sessionbinding.Store
	LoadIfOwner(id, expectedOwner string) (session.Session, error)
	UpsertSessionIfOwner(sess session.Session, expectedOwner string) error
	DeleteIfOwner(id, expectedOwner string) error
}

// backendRecovery handles transparent re-initialization of backend sessions when the
// target pod is unreachable (dial error) or has lost its in-memory session state (404).
// It depends only on a narrow session interface and a forward function, so it can be
// tested without standing up a full proxy.
type backendRecovery struct {
	targetURI string
	forward   func(*http.Request) (*http.Response, error)
	sessions  recoverySessionStore
}

type tracingTransport struct {
	p        *TransparentProxy
	recovery *backendRecovery
}

func newTracingTransport(base http.RoundTripper, p *TransparentProxy) *tracingTransport {
	return &tracingTransport{
		p: p,
		recovery: &backendRecovery{
			targetURI: p.targetURI,
			forward:   base.RoundTrip,
			sessions:  p.sessionManager,
		},
	}
}

func (p *TransparentProxy) setServerInitialized() {
	if p.isServerInitialized.CompareAndSwap(false, true) {
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("server was initialized successfully", "target", p.targetURI)
	}
}

// serverInitialized returns whether the server has been initialized (thread-safe)
func (p *TransparentProxy) serverInitialized() bool {
	return p.isServerInitialized.Load()
}

// RoundTrip forwards req to the backend (see roundTripUpstream) and refuses an
// event-stream answer to a request that has no use for one (see
// refuseUnexpectedEventStream). The check covers every response roundTripUpstream
// returns, including those of the recovery replay paths, and runs before
// ReverseProxy writes any of it to the client.
func (t *tracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var postWithoutID bool
	resp, err := t.roundTripUpstream(req, &postWithoutID)
	if err != nil || resp == nil {
		return resp, err
	}
	return t.refuseUnexpectedEventStream(req, resp, postWithoutID), nil
}

// roundTripUpstream forwards req to the backend. When req is a POST whose body
// decoded to a notification or a response (a message with no request id), it
// sets *postWithoutID so RoundTrip can refuse an event stream answering it.
//
// nolint:gocyclo // This function handles multiple request types and is complex by design
func (t *tracingTransport) roundTripUpstream(req *http.Request, postWithoutID *bool) (*http.Response, error) {
	// Always rewrite Host header to match the target URL to avoid "Invalid Host" errors
	// from backends with strict host validation (e.g., Django ALLOWED_HOSTS, FastAPI TrustedHostMiddleware).
	// Without this, the backend receives the proxy's Host header (e.g., Kubernetes service DNS name)
	// instead of its own hostname, causing validation failures.
	// See: https://github.com/stacklok/stacklok-epics/issues/231
	if req.URL.Host != req.Host {
		req.Host = req.URL.Host
	}

	slog.Debug("outbound request to upstream",
		"method", req.Method,
		"url", req.URL.String(),
		"host", req.Host,
		"accept", req.Header.Get("Accept"),
		"content_type", req.Header.Get("Content-Type"),
	)

	reqBody, err := readRequestBody(req)
	if err != nil {
		// Never forward a partial body, even on non-size read errors.
		if bodylimit.IsRequestTooLarge(err) {
			slog.Warn("rejected unreadable MCP request body", "reason", "body_too_large")
			return plainResponse(req, http.StatusRequestEntityTooLarge, "Request Entity Too Large"), nil
		}
		slog.Warn("rejected unreadable MCP request body", "reason", "read_error")
		return plainResponse(req, http.StatusBadRequest, "Invalid request body"), nil
	}

	sawInitialize := false
	revision := mcp.RevisionLegacy
	// Only ID-bearing requests are classified, supply an ID for local errors,
	// and have their upstream response validated. Notifications, client
	// responses and bodiless GET/DELETE leave them absent.
	var (
		requestID any
		rpcID     jsonrpc2.ID
		rpcMethod string
	)

	if req.Method == http.MethodPost {
		msg, err := mcp.DecodeMessage(reqBody)
		if err != nil {
			return mcp.ClassificationErrorResponse(req, nil, err), nil
		}
		rpcRequest, isRequest := msg.(*jsonrpc2.Request)
		*postWithoutID = !isRequest || !rpcRequest.ID.IsValid()
		if isRequest {
			sawInitialize = rpcRequest.Method == "initialize"
			if rpcRequest.ID.IsValid() {
				requestID = rpcRequest.ID.Raw()
				rpcID, rpcMethod = rpcRequest.ID, rpcRequest.Method
				meta := mcp.ExtractMeta(rpcRequest.Params)
				rev, cerr := mcp.ClassifyRevision(rpcRequest.Method, meta, req.Header.Get("MCP-Protocol-Version"))
				if cerr != nil {
					// Malformed Modern request: reject before the backend is ever contacted.
					return mcp.ClassificationErrorResponse(req, requestID, cerr), nil
				}
				revision = rev
			}
		}
	}
	//nolint:gosec // G706: logging target URI from config
	slog.Debug("classified request revision", "modern", revision == mcp.RevisionModern, "target", t.p.targetURI)

	// The response to an id-bearing request is validated below, which needs its
	// bytes in the clear. Without the client's Accept-Encoding, Go's transport
	// asks for gzip itself and decodes it (as mcp.WithoutAcceptEncoding does for
	// the filters). req is the outbound clone httputil.ReverseProxy owns, and the
	// redirect and recovery paths derive their requests from it.
	if requestID != nil {
		req.Header.Del("Accept-Encoding")
	}

	// Transparent requests forward backend session authority even for Modern MCP.
	clientSID, carrierErr := requestSessionID(req)
	if carrierErr != nil {
		return session.NotFoundResponse(req, requestID), nil
	}
	// Legacy SSE establishes its session through an endpoint event before initialize.
	// An unspecified transport (thv proxy) uses the endpoint's query carrier; it
	// must pass the same ownership check below, not start a streamable session.
	legacySSE := t.p.transportType == types.TransportTypeSSE.String()
	if t.p.transportType == "" {
		for _, key := range sessionQueryKeys {
			legacySSE = legacySSE || req.URL.Query().Has(key)
		}
	}
	startsSession := sawInitialize && !legacySSE
	var (
		routedSession session.Session
		expectedOwner string
	)
	if startsSession {
		clientSID = ""
		req.Header.Del("Mcp-Session-Id")
		rewriteSessionQuery(req.URL, "")
	} else if clientSID != "" {
		identity, _ := auth.IdentityFromContext(req.Context())
		expectedOwner, err = sessionbinding.FromIdentity(identity)
		if err != nil {
			return session.NotFoundResponse(req, requestID), nil
		}
		routedSession, err = t.p.sessionManager.LoadIfOwner(normalizeSessionID(clientSID), expectedOwner)
		if err != nil {
			return ownershipErrorResponse(req, requestID, err), nil
		}
		if !sessionAllowsPath(routedSession, req.Method, req.URL.Path) {
			return session.NotFoundResponse(req, requestID), nil
		}
	}

	if clientSID != "" {
		// Route only from the same snapshot whose ownership was atomically validated.
		if backendURL, exists := routedSession.GetMetadataValue(sessionMetadataBackendURL); exists {
			if parsed, err := url.Parse(backendURL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
				req.URL.Scheme, req.URL.Host, req.Host = parsed.Scheme, parsed.Host, parsed.Host
			}
		}
		if backendSID, exists := routedSession.GetMetadataValue(sessionMetadataBackendSID); exists && backendSID != "" {
			req.Header.Set("Mcp-Session-Id", backendSID)
			rewriteSessionQuery(req.URL, backendSID)
		}
	}

	// Attach an httptrace to capture the actual backend pod IP after kube-proxy
	// DNAT resolves the ClusterIP to a specific pod. The captured address is stored
	// as backend_url so follow-up requests always reach the same pod, even after a
	// proxy runner restart that would otherwise lose the in-memory routing state.
	var capturedPodAddr string
	if sawInitialize {
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				capturedPodAddr = info.Conn.RemoteAddr().String()
			},
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	}

	resp, err := followRedirects(t.recovery.forward, req, reqBody)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			// Expected during shutdown or client disconnect—silently ignore
			return nil, err
		}
		// Never recover during initialize: streamable HTTP has discarded the
		// supplied SID, and legacy SSE is still completing its first handshake.
		if isDialError(err) && !sawInitialize {
			req.Header.Set("Mcp-Session-Id", clientSID)
			if reInitResp, reInitErr := t.recovery.reinitializeAndReplay(req, reqBody); reInitResp != nil || reInitErr != nil {
				return reInitResp, reInitErr
			}
		}
		slog.Error("failed to forward request", "error", err)
		return nil, err
	}

	slog.Debug("upstream response received",
		"status", resp.StatusCode,
		"url", req.URL.String(),
		"content_type", resp.Header.Get("Content-Type"),
		"mcp_session_id", resp.Header.Get("Mcp-Session-Id"),
	)

	// Check for 401 Unauthorized response (bearer token authentication failure)
	if resp.StatusCode == http.StatusUnauthorized {
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("received 401 Unauthorized response, bearer token may be invalid",
			"target", t.p.targetURI)
		if t.p.onUnauthorizedResponse != nil {
			t.p.onUnauthorizedResponse()
		}
	}

	// Clean up session on DELETE so the transparent proxy's session manager
	// doesn't hold references until TTL expiry (#4062).
	// Remove on 2xx (successful termination) and 404 (upstream already
	// considers the session gone), since in both cases keeping a local
	// reference would only waste memory.
	if req.Method == http.MethodDelete &&
		(resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusNotFound) {
		if clientSID != "" {
			if err := t.p.sessionManager.DeleteIfOwner(normalizeSessionID(clientSID), expectedOwner); err != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return ownershipErrorResponse(req, requestID, err), nil
			}
		}
	}

	// Backend returned 404 for a non-initialize, non-DELETE request whose session IS
	// known to the proxy. This means the backend pod lost its in-memory session state
	// (e.g. it was restarted but got the same IP). Attempt transparent re-initialization
	// so the client sees no error. DELETE is excluded because the session has already
	// been cleaned up above and the 404 is the expected terminal response.
	if resp.StatusCode == http.StatusNotFound && !sawInitialize && req.Method != http.MethodDelete {
		if clientSID != "" {
			req.Header.Set("Mcp-Session-Id", clientSID)
			if reInitResp, reInitErr := t.recovery.reinitializeAndReplay(req, reqBody); reInitResp != nil || reInitErr != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return reInitResp, reInitErr
			}
		}
	}

	// Validate before the response can register a session or mark the server
	// initialized: a malformed initialize response must do neither. Responses
	// returned by the recovery replay paths above are not validated.
	if requestID != nil {
		if rejected := t.validateUpstreamResponse(req, resp, rpcID, rpcMethod); rejected != nil {
			return rejected, nil
		}
	}

	if resp.StatusCode == http.StatusOK {
		// check if we saw a valid mcp header
		ct := resp.Header.Get("Mcp-Session-Id")
		if ct != "" {
			//nolint:gosec // G706: logging session ID from HTTP response header
			slog.Debug("detected Mcp-Session-Id header", "session_id", ct)
			internalID := normalizeSessionID(ct)
			sess := session.NewProxySession(internalID)
			sess.SetMetadata(sessionMetadataBackendURL, t.recovery.podBackendURL(capturedPodAddr))
			sess.SetMetadata(sessionMetadataEndpointPath, normalizeEndpointPath(req.URL.Path))
			if sawInitialize && len(reqBody) > 0 {
				sess.SetMetadata(sessionMetadataInitBody, string(reqBody))
				sess.SetMetadata(sessionMetadataInitURI, req.URL.RequestURI())
				if hdrs := marshalInitHeaders(req.Header); hdrs != "" {
					sess.SetMetadata(sessionMetadataInitHeaders, hdrs)
				}
			}
			if err := sessionbinding.AddOwnedSession(req.Context(), t.p.sessionManager, sess); err != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return ownershipErrorResponse(req, requestID, err), nil
			}
			t.p.setServerInitialized()
			return resp, nil
		}
		// status was ok and we saw an initialize call
		if sawInitialize && !t.p.serverInitialized() {
			t.p.setServerInitialized()
			return resp, nil
		}

		// Modern (2026-07-28, stateless) has no initialize handshake, so use the
		// first successful (HTTP 200) Modern request as the readiness signal: it
		// lets the background health monitor's failures count toward shutdown,
		// which otherwise never happens for a pure-Modern server. See #5831.
		if revision == mcp.RevisionModern && !t.p.serverInitialized() {
			t.p.setServerInitialized()
		}
	}

	return resp, nil
}

func ownershipErrorResponse(req *http.Request, requestID any, err error) *http.Response {
	if errors.Is(err, sessionbinding.ErrNotFound) {
		return session.NotFoundResponse(req, requestID)
	}
	return plainResponse(req, http.StatusServiceUnavailable, "Session store unavailable")
}

// plainResponse builds a minimal text/plain *http.Response for the given status,
// used to synthesize error responses from within RoundTrip.
func plainResponse(req *http.Request, status int, body string) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader(body + "\n")),
		Request:    req,
	}
}

func readRequestBody(req *http.Request) ([]byte, error) {
	reqBody := []byte{}
	if req.Body != nil {
		buf, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		reqBody = buf
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}
	return reqBody, nil
}

// podBackendURL constructs a backend URL that targets the specific pod IP captured
// via httptrace.GotConn, using the scheme from targetURI. Falls back to targetURI
// when no address was captured (e.g. single-replica, connection reuse without a new conn),
// or when targetURI uses HTTPS — IP-literal HTTPS URLs fail TLS verification because
// server certificates are issued for hostnames, not pod IPs.
func (r *backendRecovery) podBackendURL(capturedAddr string) string {
	if capturedAddr == "" {
		return r.targetURI
	}
	parsed, err := url.Parse(r.targetURI)
	if err != nil {
		return r.targetURI
	}
	if parsed.Scheme == "https" { //nolint:goconst // protocol name, not a magic string
		return r.targetURI
	}
	parsed.Host = capturedAddr
	return parsed.String()
}

// isDialError reports whether err is a TCP dial failure, indicating that the
// target host is unreachable (pod has been terminated or rescheduled).
func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

// followRedirects wraps a forward call with same-host HTTP redirect following.
// MCP clients expect JSON-RPC responses and cannot handle 3xx redirects, so the
// proxy must resolve them before returning the response. Only same-host redirects
// are followed to prevent SSRF. The HTTP method and request body are always
// preserved (POST never becomes GET), which is correct for JSON-RPC semantics.
func followRedirects(
	forward func(*http.Request) (*http.Response, error),
	req *http.Request,
	body []byte,
) (*http.Response, error) {
	resp, err := forward(req)
	if err != nil {
		return nil, err
	}

	originalHost := req.URL.Host
	for redirectsFollowed := 0; redirectsFollowed < maxRedirects &&
		isRedirectStatus(resp.StatusCode); redirectsFollowed++ {
		location := resp.Header.Get("Location")
		if location == "" {
			break
		}

		redirectURL, parseErr := req.URL.Parse(location)
		if parseErr != nil {
			slog.Warn("failed to parse redirect Location header",
				"location", location, "error", parseErr)
			break
		}

		// Block cross-host redirects to prevent SSRF and credential leakage.
		if redirectURL.Host != originalHost {
			slog.Warn("refusing cross-host redirect from remote MCP server; update the configured target URL",
				"from_host", originalHost, "to_host", redirectURL.Host)
			break
		}

		// Block HTTPS-to-HTTP downgrades to prevent silent loss of transport security.
		//nolint:goconst // "https" is a protocol name, not a magic string worth extracting
		if req.URL.Scheme == "https" && redirectURL.Scheme == "http" {
			slog.Warn("refusing redirect that downgrades from HTTPS to HTTP",
				"from", req.URL.String(), "to", redirectURL.String())
			break
		}

		slog.Info("following HTTP redirect from remote MCP server; consider updating the server URL",
			"status", resp.StatusCode,
			"from", req.URL.String(),
			"to", redirectURL.String(),
			"redirect_number", redirectsFollowed+1)

		// Drain and close the redirect response body to release the
		// underlying connection back to the transport's connection pool.
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		// Clone preserves Method and all headers. We intentionally do not
		// change the method to GET for 301/302 (as browsers do) because
		// MCP JSON-RPC requires POST with a body on every request.
		req = req.Clone(req.Context())
		req.URL = redirectURL
		req.Host = redirectURL.Host
		if len(body) > 0 {
			req.Body = io.NopCloser(bytes.NewReader(body))
			req.ContentLength = int64(len(body))
		}

		resp, err = forward(req)
		if err != nil {
			return nil, err
		}
	}

	return resp, nil
}

// isRedirectStatus reports whether the HTTP status code is a redirect
// that should be followed. This excludes 300 (Multiple Choices), 303
// (See Other), and 304 (Not Modified) which are not standard redirects
// or would require changing the request method.
func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, // 301
		http.StatusFound,             // 302
		http.StatusTemporaryRedirect, // 307
		http.StatusPermanentRedirect: // 308
		return true
	default:
		return false
	}
}

func (r *backendRecovery) loadOwnedSession(req *http.Request, id string) (session.Session, string, error) {
	identity, _ := auth.IdentityFromContext(req.Context())
	expectedOwner, err := sessionbinding.FromIdentity(identity)
	if err != nil {
		return nil, "", sessionbinding.ErrNotFound
	}
	stored, err := r.sessions.LoadIfOwner(id, expectedOwner)
	if err != nil {
		return nil, "", err
	}
	return stored, expectedOwner, nil
}

// initHeaderAllowlist lists the headers saved from the original initialize
// request and replayed during transparent session recovery. Credentials such as
// Authorization and Cookie are intentionally excluded so they are never
// persisted in session storage.
var initHeaderAllowlist = []string{
	"Accept",
	"Accept-Language",
	"MCP-Protocol-Version",
	"User-Agent",
}

// normalizeEndpointPath returns the cleaned absolute path for p.
func normalizeEndpointPath(p string) string {
	return path.Clean("/" + p)
}

// sessionAllowsPath reports whether a request with method to reqPath is allowed
// for sess. Sessions bound to an endpoint path allow requests to that path, and
// legacy SSE sessions also allow GET requests to their stream path.
func sessionAllowsPath(sess session.Session, method, reqPath string) bool {
	endpointPath, exists := sess.GetMetadataValue(sessionMetadataEndpointPath)
	if !exists || endpointPath == "" {
		return true
	}
	norm := normalizeEndpointPath(reqPath)
	if norm == endpointPath {
		return true
	}
	if method == http.MethodGet {
		if streamPath, ok := sess.GetMetadataValue(sessionMetadataStreamPath); ok && streamPath != "" && norm == streamPath {
			return true
		}
	}
	return false
}

// marshalInitHeaders serializes the allowlisted headers from h as JSON, or
// returns "" when none are present.
func marshalInitHeaders(h http.Header) string {
	kept := make(http.Header)
	for _, name := range initHeaderAllowlist {
		if vals := h.Values(name); len(vals) > 0 {
			cp := make([]string, len(vals))
			copy(cp, vals)
			kept[textproto.CanonicalMIMEHeaderKey(name)] = cp
		}
	}
	if len(kept) == 0 {
		return ""
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return ""
	}
	return string(b)
}

// applyInitHeaders restores allowlisted headers serialized by marshalInitHeaders
// into dst.
func applyInitHeaders(dst http.Header, raw string) {
	var saved http.Header
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		return
	}
	for _, name := range initHeaderAllowlist {
		key := textproto.CanonicalMIMEHeaderKey(name)
		if vals := saved.Values(key); len(vals) > 0 {
			cp := make([]string, len(vals))
			copy(cp, vals)
			dst[key] = cp
		}
	}
}

// reinitializeAndReplay is called when the proxy detects that the backend pod
// that owned a session is no longer reachable (dial error) or has lost its
// in-memory session state (backend returned 404). It transparently:
//  1. Re-sends the stored initialize body to the ClusterIP service so kube-proxy
//     selects a healthy pod and the backend creates a new session.
//  2. Captures the new pod IP via httptrace.GotConn and stores it as backend_url.
//  3. Maps the client's original session ID to the new backend session ID.
//  4. Replays the original client request so the client sees no error.
//
// Returns (nil, nil) when there is no SID or no stored initialize body. Missing,
// unowned, or foreign sessions fail closed before any backend work.
func (r *backendRecovery) reinitializeAndReplay(req *http.Request, origBody []byte) (*http.Response, error) {
	sid := req.Header.Get("Mcp-Session-Id")
	if sid == "" {
		return nil, nil
	}
	internalSID := normalizeSessionID(sid)
	stored, expectedOwner, err := r.loadOwnedSession(req, internalSID)
	if err != nil {
		return ownershipErrorResponse(req, nil, err), nil
	}
	// Do not mutate a value returned by the authoritative store before the
	// replacement has been persisted successfully.
	sess := session.NewProxySession(internalSID)
	for key, value := range stored.GetMetadata() {
		sess.SetMetadata(key, value)
	}

	initBody, hasInit := sess.GetMetadataValue(sessionMetadataInitBody)
	if !hasInit || initBody == "" {
		// No stored init body — cannot re-initialize transparently.
		// Reset backend_url to ClusterIP so the next request goes through
		// kube-proxy and lets the client receive a clean 404 to re-initialize.
		sess.SetMetadata(sessionMetadataBackendURL, r.targetURI)
		if err := r.sessions.UpsertSessionIfOwner(sess, expectedOwner); err != nil {
			return ownershipErrorResponse(req, nil, err), nil
		}
		return nil, nil
	}

	slog.Debug("backend session lost; transparently re-initializing",
		"session_id", sid, "target", r.targetURI)

	// Capture the new pod IP via GotConn on the re-initialize connection.
	var capturedPodAddr string
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			capturedPodAddr = info.Conn.RemoteAddr().String()
		},
	}
	initCtx := httptrace.WithClientTrace(req.Context(), trace)

	initReq, err := r.buildInitRequest(initCtx, req, sess, initBody)
	if err != nil {
		return nil, nil
	}

	initResp, err := r.forward(initReq)
	if err != nil {
		slog.Error("transparent re-initialize failed", "error", err)
		return nil, err
	}
	_, _ = io.Copy(io.Discard, initResp.Body)
	_ = initResp.Body.Close()

	newBackendSID := initResp.Header.Get("Mcp-Session-Id")
	if newBackendSID == "" {
		slog.Debug("re-initialize response contained no Mcp-Session-Id; falling back to ClusterIP")
		sess.SetMetadata(sessionMetadataBackendURL, r.targetURI)
		if err := r.sessions.UpsertSessionIfOwner(sess, expectedOwner); err != nil {
			return ownershipErrorResponse(req, nil, err), nil
		}
		return nil, nil
	}

	// Reserve the backend ID before routing to it, so recovery cannot adopt an
	// ID already owned by another principal. Preserve the original owner record.
	backendInternalSID := normalizeSessionID(newBackendSID)
	reservedBackend := backendInternalSID != internalSID
	if reservedBackend {
		if err := r.reserveBackendSession(req.Context(), sess, backendInternalSID); err != nil {
			return ownershipErrorResponse(req, nil, err), nil
		}
	}

	// Update session: point backend_url at the newly-discovered pod and record
	// the backend session ID so tracingTransport.RoundTrip rewrites Mcp-Session-Id on outbound requests.
	newPodURL := r.podBackendURL(capturedPodAddr)
	sess.SetMetadata(sessionMetadataBackendURL, newPodURL)
	// Store the raw backend session ID (not normalized) because the Rewrite closure
	// uses this value verbatim as the outbound Mcp-Session-Id header. Normalizing
	// would change non-UUID IDs to a UUID v5 hash the backend never issued.
	sess.SetMetadata(sessionMetadataBackendSID, newBackendSID)
	if upsertErr := r.sessions.UpsertSessionIfOwner(sess, expectedOwner); upsertErr != nil {
		return r.failedRecoveryResponse(req, upsertErr, reservedBackend, backendInternalSID, expectedOwner)
	}

	return r.replay(req, origBody, newBackendSID, newPodURL)
}

// buildInitRequest constructs a fresh initialize request to the ClusterIP using
// the original initialize URI and allowlisted headers stored on sess.
func (r *backendRecovery) buildInitRequest(
	ctx context.Context,
	req *http.Request,
	sess session.Session,
	initBody string,
) (*http.Request, error) {
	parsedTarget, err := url.Parse(r.targetURI)
	if err != nil {
		return nil, err
	}
	initURL := *req.URL
	if initURI, ok := sess.GetMetadataValue(sessionMetadataInitURI); ok && initURI != "" {
		if parsedInit, parseErr := url.ParseRequestURI(initURI); parseErr == nil {
			initURL = *parsedInit
		}
	}
	initURL.Scheme = parsedTarget.Scheme
	initURL.Host = parsedTarget.Host
	rewriteSessionQuery(&initURL, "")

	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost, initURL.String(), bytes.NewReader([]byte(initBody)))
	if err != nil {
		return nil, err
	}
	// Replay only the allowlisted headers saved from the original initialize
	// request plus the current request's Authorization header (which belongs to
	// the same authenticated owner and may carry a refreshed token). Arbitrary
	// headers from the triggering request are not forwarded.
	if rawHdrs, ok := sess.GetMetadataValue(sessionMetadataInitHeaders); ok && rawHdrs != "" {
		applyInitHeaders(initReq.Header, rawHdrs)
	}
	if authz := req.Header.Get("Authorization"); authz != "" {
		initReq.Header.Set("Authorization", authz)
	}
	initReq.Header.Set("Content-Type", "application/json")
	return initReq, nil
}

// reserveBackendSession reserves backendInternalSID for the current caller and
// copies endpoint/stream path bindings from sess.
func (r *backendRecovery) reserveBackendSession(
	ctx context.Context,
	sess session.Session,
	backendInternalSID string,
) error {
	backendSession := session.NewProxySession(backendInternalSID)
	if ep, ok := sess.GetMetadataValue(sessionMetadataEndpointPath); ok && ep != "" {
		backendSession.SetMetadata(sessionMetadataEndpointPath, ep)
	}
	if sp, ok := sess.GetMetadataValue(sessionMetadataStreamPath); ok && sp != "" {
		backendSession.SetMetadata(sessionMetadataStreamPath, sp)
	}
	return sessionbinding.AddOwnedSession(ctx, r.sessions, backendSession)
}

func (r *backendRecovery) failedRecoveryResponse(
	req *http.Request,
	upsertErr error,
	reservedBackend bool,
	backendInternalSID, expectedOwner string,
) (*http.Response, error) {
	if reservedBackend {
		if cleanupErr := r.sessions.DeleteIfOwner(backendInternalSID, expectedOwner); cleanupErr != nil {
			slog.Warn("failed to remove backend session reservation after recovery failure", "error", cleanupErr)
		}
		// The backend-created session is left for backend expiry. Terminating it
		// cannot be made atomic with releasing and potentially reusing its ID.
	}
	return ownershipErrorResponse(req, nil, upsertErr), nil
}

// replay uses only the newly reserved backend SID. podBackendURL preserves the
// original hostname for HTTPS, where an IP literal would fail TLS verification.
func (r *backendRecovery) replay(req *http.Request, origBody []byte, backendSID, backendURL string) (*http.Response, error) {
	target, err := url.Parse(backendURL)
	if err != nil {
		return nil, err
	}
	replayReq := req.Clone(req.Context())
	replayReq.URL.Scheme = target.Scheme
	replayReq.URL.Host = target.Host
	replayReq.Host = target.Host
	replayReq.Header.Set("Mcp-Session-Id", backendSID)
	rewriteSessionQuery(replayReq.URL, backendSID)
	replayReq.Body = io.NopCloser(bytes.NewReader(origBody))
	replayReq.ContentLength = int64(len(origBody))
	// origBody is fully buffered, so chunked encoding is unnecessary and would
	// suppress the Content-Length header. Clear any TransferEncoding copied from
	// the original request so net/http sends Content-Length instead.
	replayReq.TransferEncoding = nil

	slog.Debug("replaying original request after transparent re-initialization")
	resp, err := r.forward(replayReq)
	if err != nil {
		return nil, err
	}
	if returnedSID := resp.Header.Get("Mcp-Session-Id"); returnedSID != "" {
		returnedSession := session.NewProxySession(normalizeSessionID(returnedSID))
		if err := sessionbinding.AddOwnedSession(req.Context(), r.sessions, returnedSession); err != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return ownershipErrorResponse(req, nil, err), nil
		}
	}
	return resp, nil
}

// modifyResponse modifies HTTP responses based on transport-specific requirements.
// Delegates to the appropriate ResponseProcessor based on transport type.
func (p *TransparentProxy) modifyResponse(resp *http.Response) error {
	dropBackendChallenge(resp, p.authInfoHandler != nil)
	return p.responseProcessor.ProcessResponse(resp)
}

// dropBackendChallenge removes the backend's WWW-Authenticate header from the
// final response, and its trailer, when the proxy authenticates clients itself.
// The proxy then is the protected resource the client signs in to: it issues
// its own challenge and serves its own protected resource metadata. A backend
// challenge would name another resource or authorization server, and a client
// that follows it would sign in there with the proxy's identity provider.
//
// proxyAuthenticatesClients is authInfoHandler != nil, which holds for OIDC
// validation with the Authorization header. OIDC with tokenHeader leaves
// authInfoHandler nil, and CreateMiddleware allows tokenHeader only for vMCP,
// so it never reaches this proxy; if that changes, this check must change too.
//
// A backend 401 must still carry a challenge (RFC 9110 §15.5.2), and MCP
// clients read the resource metadata URL from it, so on a 401 the proxy sets
// the challenge of the token validator that admitted the request, as the
// validator does when it refuses an unusable upstream token. Other statuses,
// 403 included, go out without a challenge. Without client authentication the
// backend's challenge is the only one and is passed through.
func dropBackendChallenge(resp *http.Response, proxyAuthenticatesClients bool) {
	if !proxyAuthenticatesClients || resp == nil {
		return
	}
	resp.Header.Del("WWW-Authenticate")
	resp.Trailer.Del("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized {
		return
	}
	if resp.Request == nil {
		return
	}
	challenge, ok := auth.BearerChallengeFromContext(resp.Request.Context())
	if !ok {
		slog.Debug("backend answered 401 and no token validator challenge is on the request; sending none",
			"status", resp.StatusCode)
		return
	}
	resp.Header.Set("WWW-Authenticate", challenge.Header(auth.OAuthErrInvalidToken, backendRefusalDescription))
}

// backendRefusalDescription is the error_description of the challenge the proxy sets
// on a backend 401.
const backendRefusalDescription = "the MCP server refused the request"

// setXForwardedHeaders populates the standard X-Forwarded-* headers on the
// outbound request. For remote upstreams X-Forwarded-Host is removed: a
// third-party server may use it to construct redirect URLs pointing back at
// the proxy, producing 307 redirect loops. X-Forwarded-For is kept so remote
// backends can still log the client IP. Client-supplied X-Forwarded-* values
// never pass through either way — httputil strips them from the outbound
// request before Rewrite runs.
//
// For remote upstreams X-Forwarded-Proto is also rewritten to the scheme of
// the actual upstream connection. SetXForwarded derives it from the inbound
// connection, which behind a TLS-terminating load balancer is plain HTTP even
// though the upstream is reached over HTTPS. Upstreams that redirect when
// X-Forwarded-Proto != https would otherwise 301-loop forever. The upstream
// scheme is supplied by the caller (parsed once from targetURI in Start) to
// avoid re-parsing on every request.
func (p *TransparentProxy) setXForwardedHeaders(pr *httputil.ProxyRequest, upstreamScheme string) {
	pr.SetXForwarded()
	if p.isRemote {
		pr.Out.Header.Del("X-Forwarded-Host")
		if upstreamScheme != "" {
			pr.Out.Header.Set("X-Forwarded-Proto", upstreamScheme)
			slog.Debug("set X-Forwarded-Proto for remote upstream",
				"scheme", upstreamScheme, "target", p.targetURI)
		}
	}
}

// stripConsentCookie removes only remembered-consent cookies (__Host-thv_consent_*),
// retaining other cookie pairs across all Cookie header lines.
// The caller supplies the outbound header.
func stripConsentCookie(header http.Header) {
	var kept []string
	removed := false
	for key, values := range header {
		if !strings.EqualFold(key, "Cookie") {
			continue
		}
		for _, value := range values {
			var pairs []string
			for _, pair := range strings.Split(value, ";") {
				name, _, ok := strings.Cut(strings.TrimSpace(pair), "=")
				if ok && strings.HasPrefix(strings.TrimSpace(name), "__Host-thv_consent_") {
					removed = true
					continue
				}
				pairs = append(pairs, pair)
			}
			if len(pairs) > 0 {
				kept = append(kept, strings.Join(pairs, ";"))
			}
		}
	}
	if !removed {
		return
	}
	for key := range header {
		if strings.EqualFold(key, "Cookie") {
			delete(header, key)
		}
	}
	if len(kept) > 0 {
		header["Cookie"] = kept
	}
}

// Start starts the transparent proxy.
// nolint:gocyclo // This function handles multiple startup scenarios and is complex by design
func (p *TransparentProxy) Start(ctx context.Context) error {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	// Guard against calling Start() after Stop()
	if p.stopped {
		return fmt.Errorf("proxy has been stopped")
	}

	// Parse the target URI
	targetURL, err := url.Parse(p.targetURI)
	if err != nil {
		return fmt.Errorf("failed to parse target URI: %w", err)
	}

	// Create a reverse proxy
	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			if p.stripConsentCookie {
				stripConsentCookie(pr.Out.Header)
			}
			p.setXForwardedHeaders(pr, targetURL.Scheme)

			// Stash the original inbound request in the outbound request's
			// context so that ModifyResponse (SSE response processor) can
			// read the client's real headers instead of the auto-injected
			// X-Forwarded-* values that SetXForwarded() wrote to pr.Out.
			ctx := InboundRequestToContext(pr.Out.Context(), pr.In)
			pr.Out = pr.Out.WithContext(ctx)

			// Rewrite path to the remote server's path when configured.
			// When the remote URL has a path (e.g., /v2/mcp), the target URI only
			// contains the scheme+host. The client sends to /mcp (default MCP
			// endpoint) but the remote server expects /v2/mcp. We replace the
			// request path with the remote server's configured path.
			if p.remoteBasePath != "" {
				pr.Out.URL.Path = p.remoteBasePath
				pr.Out.URL.RawPath = ""
			}

			// Merge query parameters from the remote URL into the outbound request.
			// Remote params are prepended so they appear first; most HTTP servers
			// adopt first-value-wins semantics for duplicate keys, ensuring operator
			// configured values (e.g., toolsets=core,alerting) take precedence over
			// any client-supplied params with the same key.
			// Raw string concatenation is intentional: url.Values.Encode() would
			// percent-encode characters like commas that some APIs expect as literals.
			if p.remoteRawQuery != "" {
				merged := p.remoteRawQuery
				if pr.Out.URL.RawQuery != "" {
					merged += "&" + pr.Out.URL.RawQuery
				}
				pr.Out.URL.RawQuery = merged
			}

			// Inject OpenTelemetry trace propagation headers for downstream tracing
			if pr.Out.Context() != nil {
				otel.GetTextMapPropagator().Inject(pr.Out.Context(), propagation.HeaderCarrier(pr.Out.Header))
			}
		},
	}

	proxy.Transport = newTracingTransport(p.upstreamTransport(), p)
	proxy.ModifyResponse = func(resp *http.Response) error {
		return p.modifyResponse(resp)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r) // #nosec G704 -- target URL is the configured backend MCP server
	})

	// Create a mux to handle both proxy and health endpoints
	mux := http.NewServeMux()

	// Apply middleware chain in reverse order (last middleware is applied first)
	var finalHandler http.Handler = handler
	for i := len(p.middlewares) - 1; i >= 0; i-- {
		finalHandler = p.middlewares[i].Function(finalHandler)
		slog.Debug("applied middleware", "name", p.middlewares[i].Name)
	}

	// 1. Mount prefix handlers first (user-specified, most specific paths)
	// These are registered first but Go's ServeMux longest-match routing ensures
	// more specific paths take precedence regardless of registration order.
	for prefix, prefixHandler := range p.prefixHandlers {
		mux.Handle(prefix, prefixHandler)
		slog.Debug("mounted prefix handler", "prefix", prefix)
	}

	// 2. Mount health check endpoint if enabled, otherwise return 404
	// (prevents /health from being proxied to the backend)
	if p.healthChecker != nil {
		mux.Handle("/health", p.healthChecker)
	} else {
		mux.HandleFunc("/health", http.NotFound)
	}

	// 3. Mount Prometheus metrics endpoint if handler is provided (no middlewares),
	// otherwise return 404 (prevents /metrics from being proxied to the backend).
	//
	// The runner no longer supplies a handler here: metrics are served on a
	// separate diagnostics listener (see pkg/diagnostics) so access can be
	// restricted by port, which NetworkPolicy can express and a shared port
	// cannot. Registering "/metrics" on this mux would also outrank the "/"
	// catch-all below and so sit outside the middleware chain.
	if p.prometheusHandler != nil {
		mux.Handle("/metrics", p.prometheusHandler)
		slog.Debug("prometheus metrics endpoint enabled at /metrics")
	} else {
		mux.Handle(diagnostics.MetricsPath, diagnostics.NotServedHereHandler())
	}

	// 4. Mount RFC 9728 OAuth Protected Resource discovery endpoint (no middlewares)
	// Note: This is DIFFERENT from the auth server's /.well-known/oauth-authorization-server
	// Always register so OAuth discovery gets a clean 404 JSON when auth is off,
	// instead of falling through to the proxy catch-all.
	wellKnownHandler := auth.NewWellKnownHandler(p.authInfoHandler)
	mux.Handle("/.well-known/", wellKnownHandler)
	if p.authInfoHandler != nil {
		slog.Debug("rfc 9728 OAuth discovery endpoint enabled at /.well-known/oauth-protected-resource")
	}

	// 5. Catch-all proxy handler (least specific - ServeMux routing handles precedence)
	// Note: No manual path checking needed - ServeMux longest-match routing ensures
	// more specific paths registered above take precedence over this catch-all.
	finalHandler = rejectConnectionNamedHeaders(p.methodGate(finalHandler))
	mux.Handle("/", finalHandler)

	// Use ListenConfig with SO_REUSEADDR to allow port reuse after unclean shutdown
	// (e.g., after laptop sleep where zombie processes may hold ports)
	lc := socket.ListenConfig()
	ln, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf("%s:%d", p.host, p.port))
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}
	p.listener = ln

	// Create the server
	p.server = &http.Server{
		Addr:              fmt.Sprintf("%s:%d", p.host, p.port),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,   // Prevent Slowloris attacks
		ReadTimeout:       p.readTimeout,      // Bound slow body uploads
		IdleTimeout:       defaultIdleTimeout, // Prevent idle keep-alive connections from blocking Shutdown()
	}

	// Capture server in local variable to avoid race with Stop()
	server := p.server
	go func() {
		err := server.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			var opErr *net.OpError
			if errors.As(err, &opErr) && opErr.Op == "accept" {
				// Expected when listener is closed—silently return
				return
			}
			slog.Error("transparent proxy error", "error", err)
		}
	}()
	// Start health-check monitoring only if health checker is enabled
	if p.healthChecker != nil {
		go p.monitorHealth(ctx)
	}

	return nil
}

// ListenerAddr returns the network address the proxy is listening on.
// Returns an empty string if the proxy has not been started.
func (p *TransparentProxy) ListenerAddr() string {
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// CloseListener closes the listener for the transparent proxy.
func (p *TransparentProxy) CloseListener() error {
	if p.listener != nil {
		return p.listener.Close()
	}
	return nil
}

// performHealthCheckRetry performs a retry health check after a delay
// Returns true if the retry was successful (health check recovered), false otherwise
func (p *TransparentProxy) performHealthCheckRetry(ctx context.Context) bool {
	retryTimer := time.NewTimer(p.healthCheckRetryDelay)
	defer retryTimer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-p.shutdownCh:
		return false
	case <-retryTimer.C:
		retryAlive := p.healthChecker.CheckHealth(ctx)
		if retryAlive.Status == healthcheck.StatusHealthy {
			//nolint:gosec // G706: logging target URI from config
			slog.Debug("health check recovered after retry", "target", p.targetURI)
			return true
		}
		return false
	}
}

// healthCheckURL returns the URL the health checker pings. A remote workload's
// targetURI holds only the scheme and host, so the remote URL's path and query are
// added back; otherwise the check would reach the host's root, which on a shared
// host can answer while the MCP endpoint fails.
func (p *TransparentProxy) healthCheckURL() string {
	if p.remoteBasePath == "" && p.remoteRawQuery == "" {
		return p.targetURI
	}
	u, err := url.Parse(p.targetURI)
	if err != nil {
		return p.targetURI
	}
	if p.remoteBasePath != "" {
		u.Path = p.remoteBasePath
	}
	u.RawQuery = p.remoteRawQuery
	return u.String()
}

// healthFailureOutcome is what handleHealthCheckFailure decided about a failed check.
type healthFailureOutcome int

const (
	// failureCounted means the failure is below the threshold; monitoring continues.
	failureCounted healthFailureOutcome = iota
	// failureReported means a remote server reached the threshold and
	// onHealthCheckFailed was called; monitoring continues so recovery is seen.
	failureReported
	// failureStop means monitoring must stop: a local server reached the threshold
	// and the proxy was stopped, or the proxy is shutting down.
	failureStop
)

// handleHealthCheckFailure handles a failed health check, including retry logic.
// Once failures reach the threshold it fires onHealthCheckFailed. A local proxy
// then stops, because ToolHive owns the container lifecycle. A remote proxy keeps
// running so monitorHealth can see the server come back.
// Returns the updated failure count and what monitorHealth should do next.
func (p *TransparentProxy) handleHealthCheckFailure(
	ctx context.Context,
	consecutiveFailures int,
	status healthcheck.HealthStatus,
) (int, healthFailureOutcome) {
	consecutiveFailures++
	//nolint:gosec // G706: logging target URI from config and health status
	slog.Warn("health check failed",
		"target", p.targetURI,
		"attempt", consecutiveFailures,
		"max_attempts", p.healthCheckFailureThreshold,
		"status", status)

	if consecutiveFailures < p.healthCheckFailureThreshold {
		if p.performHealthCheckRetry(ctx) {
			return 0, failureCounted
		}
		// A retry cut short by shutdown, or failed because of it, says nothing
		// about the server; stop before the next tick can count it.
		if p.shuttingDown(ctx) {
			return consecutiveFailures, failureStop
		}
		return consecutiveFailures, failureCounted
	}

	if p.isRemote {
		// ToolHive does not own a remote server's lifecycle, and it may come back
		// (for example a scale-to-zero backend after a cold start), so keep
		// monitoring instead of stopping.
		//nolint:gosec // G706: logging target URI from config
		slog.Warn("remote server failed consecutive health checks; marking unhealthy and monitoring for recovery",
			"target", p.targetURI, "attempts", p.healthCheckFailureThreshold)
		if p.onHealthCheckFailed != nil {
			p.onHealthCheckFailed()
		}
		return consecutiveFailures, failureReported
	}

	// All retries exhausted, initiate shutdown
	//nolint:gosec // G706: logging target URI from config
	slog.Error("health check failed after consecutive attempts; initiating proxy shutdown",
		"target", p.targetURI, "attempts", p.healthCheckFailureThreshold)
	if p.onHealthCheckFailed != nil {
		p.onHealthCheckFailed()
	}
	if err := p.Stop(ctx); err != nil {
		slog.Error("failed to stop proxy",
			"target", p.targetURI, "error", err)
	}
	return consecutiveFailures, failureStop
}

// notifyHealthCheckRecovered calls onHealthCheckRecovered and reports whether the
// recovery is handled. A nil callback counts as handled; an error leaves it pending
// so the next passing check calls the callback again.
func (p *TransparentProxy) notifyHealthCheckRecovered() bool {
	if p.onHealthCheckRecovered == nil {
		return true
	}
	if err := p.onHealthCheckRecovered(); err != nil {
		//nolint:gosec // G706: logging target URI from config
		slog.Warn("failed to report remote server recovery; retrying on the next passing health check",
			"target", p.targetURI, "error", err)
		return false
	}
	return true
}

// shuttingDown reports whether the health monitor's context is cancelled or Stop
// has been called. A check that was in flight when shutdown began fails for that
// reason alone, so its result must not reach the status callbacks.
func (p *TransparentProxy) shuttingDown(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	select {
	case <-p.shutdownCh:
		return true
	default:
		return false
	}
}

// healthMonitorState is what monitorHealth carries between checks. Only the
// monitorHealth goroutine uses it.
type healthMonitorState struct {
	consecutiveFailures int
	// reportedUnhealthy is set once a remote server reaches the failure threshold
	// and onHealthCheckFailed has been called. Only a remote proxy keeps monitoring
	// past that point.
	reportedUnhealthy bool
	// recoveryPending is set when a remote server reported unhealthy passes a check,
	// and stays set until onHealthCheckRecovered reports the recovery handled, so a
	// failed status write is retried on the next passing check.
	recoveryPending bool
}

func (p *TransparentProxy) monitorHealth(parentCtx context.Context) {
	ticker := time.NewTicker(p.healthCheckInterval)
	defer ticker.Stop()

	// With health checks enabled, each check records the result /health answers
	// from, so check once before the first tick.
	p.healthChecker.CheckHealth(parentCtx)

	var state healthMonitorState

	for {
		select {
		case <-parentCtx.Done():
			//nolint:gosec // G706: logging target URI from config
			slog.Debug("context cancelled, stopping health monitor", "target", p.targetURI)
			return
		case <-p.shutdownCh:
			//nolint:gosec // G706: logging target URI from config
			slog.Debug("shutdown initiated, stopping health monitor", "target", p.targetURI)
			return
		case <-ticker.C:
			alive := p.healthChecker.CheckHealth(parentCtx)

			// The check can run for up to the ping timeout. If shutdown began
			// meanwhile, its result is not the server's, and a callback now would
			// overwrite the status the shutdown path writes.
			if p.shuttingDown(parentCtx) {
				//nolint:gosec // G706: logging target URI from config
				slog.Debug("shutdown began during health check, stopping health monitor", "target", p.targetURI)
				return
			}

			// A local server's failures count toward shutdown only once it is
			// initialized, so a slow container start is not mistaken for a failure.
			// A remote server that keeps failing never initializes, so its failures
			// always count.
			if !p.isRemote && !p.serverInitialized() {
				//nolint:gosec // G706: logging target URI from config
				slog.Debug("mcp server not initialized yet, not counting health check",
					"target", p.targetURI, "status", alive.Status)
				continue
			}

			if alive.Status == healthcheck.StatusHealthy {
				p.recordHealthCheckPass(&state)
				continue
			}
			if !p.recordHealthCheckFailure(parentCtx, &state, alive.Status) {
				return
			}
		}
	}
}

// recordHealthCheckFailure updates state for a failed check and reports whether
// monitoring should continue.
func (p *TransparentProxy) recordHealthCheckFailure(
	ctx context.Context,
	state *healthMonitorState,
	status healthcheck.HealthStatus,
) bool {
	if state.reportedUnhealthy {
		// Already reported unhealthy. Notify again, skipping the warning and the
		// retry path, so a status write that failed, or another writer's status,
		// is put right; the callback writes only when the status is not already
		// unhealthy.
		//nolint:gosec // G706: logging target URI from config and health status
		slog.Debug("remote server still unhealthy", "target", p.targetURI, "status", status)
		if p.onHealthCheckFailed != nil {
			p.onHealthCheckFailed()
		}
		return true
	}

	var outcome healthFailureOutcome
	state.consecutiveFailures, outcome = p.handleHealthCheckFailure(ctx, state.consecutiveFailures, status)
	switch outcome {
	case failureStop:
		return false
	case failureReported:
		// A fresh unhealthy report supersedes a recovery not yet reported.
		state.reportedUnhealthy = true
		state.recoveryPending = false
	case failureCounted:
		// Below the threshold; a pending recovery stays pending.
	}
	return true
}

// recordHealthCheckPass updates state for a passing check, and reports a
// recovery to onHealthCheckRecovered while one is pending.
func (p *TransparentProxy) recordHealthCheckPass(state *healthMonitorState) {
	if state.reportedUnhealthy {
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("remote server recovered from unhealthy", "target", p.targetURI)
		state.reportedUnhealthy = false
		state.recoveryPending = true
	} else if state.consecutiveFailures > 0 {
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("health check recovered",
			"target", p.targetURI, "previous_failures", state.consecutiveFailures)
	}
	state.consecutiveFailures = 0

	if state.recoveryPending {
		state.recoveryPending = !p.notifyHealthCheckRecovered()
	}
}

// Stop stops the transparent proxy.
func (p *TransparentProxy) Stop(ctx context.Context) error {
	p.mutex.Lock()

	// Check if already stopped
	if p.stopped {
		p.mutex.Unlock()
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("proxy is already stopped, skipping", "target", p.targetURI)
		return nil
	}

	// Mark as stopped and signal shutdown under the lock
	p.stopped = true
	close(p.shutdownCh)

	// Capture server reference and nil it out under the lock so no other
	// goroutine can race on p.server after we release the mutex.
	server := p.server
	p.server = nil

	// Release the lock before server.Shutdown() so IsRunning() is not blocked
	// while long-lived connections drain.
	p.mutex.Unlock()

	if server != nil {
		// Use the caller's context if still valid; fall back to a fresh one
		// when the caller's context is already cancelled (e.g. the health
		// monitor calls Stop() after its parent context is done).
		base := ctx
		if base.Err() != nil {
			base = context.Background()
		}
		shutdownCtx, cancel := context.WithTimeout(base, p.shutdownTimeout)
		defer cancel()

		err := server.Shutdown(shutdownCtx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				// Graceful shutdown timed out — force-close remaining connections
				slog.Warn("graceful shutdown timed out, force-closing connections",
					"target", p.targetURI, "timeout", p.shutdownTimeout)
				if closeErr := server.Close(); closeErr != nil {
					slog.Warn("error during forced server close", "error", closeErr)
				}
			} else if !errors.Is(err, http.ErrServerClosed) {
				slog.Warn("error during proxy shutdown", "error", err)
				return err
			}
		}
		//nolint:gosec // G706: logging target URI from config
		slog.Debug("server stopped successfully", "target", p.targetURI)
	}

	// Stop the session manager to terminate its cleanup goroutine and close any
	// underlying storage connections (e.g. Redis client) opened via WithSessionStorage.
	if p.sessionManager != nil {
		if err := p.sessionManager.Stop(); err != nil {
			slog.Warn("error stopping session manager", "error", err)
		}
	}

	// Drain idle connections on the proxy-owned upstream transport now that
	// server.Shutdown has finished serving in-flight requests.
	if p.ownedTransport != nil {
		p.ownedTransport.CloseIdleConnections()
	}

	return nil
}

// IsRunning checks if the proxy is running.
func (p *TransparentProxy) IsRunning() (bool, error) {
	// No mutex needed: shutdownCh is closed under the lock in Stop(),
	// and a select on a closed channel is goroutine-safe by design.
	select {
	case <-p.shutdownCh:
		return false, nil
	default:
		return true, nil
	}
}

// GetMessageChannel returns the channel for messages to/from the destination.
// This is not used in the TransparentProxy implementation as it forwards HTTP requests directly.
func (*TransparentProxy) GetMessageChannel() chan jsonrpc2.Message {
	return nil
}

// SendMessageToDestination sends a message to the destination.
// This is not used in the TransparentProxy implementation as it forwards HTTP requests directly.
func (*TransparentProxy) SendMessageToDestination(_ jsonrpc2.Message) error {
	return fmt.Errorf("SendMessageToDestination not implemented for TransparentProxy")
}

// ForwardResponseToClients forwards a response from the destination to clients.
// This is not used in the TransparentProxy implementation as it forwards HTTP requests directly.
func (*TransparentProxy) ForwardResponseToClients(_ context.Context, _ jsonrpc2.Message) error {
	return fmt.Errorf("ForwardResponseToClients not implemented for TransparentProxy")
}

// connectionHopByHopTokens are the only values a client may list in its
// Connection header: "close" and the standard hop-by-hop header names
// (RFC 9110 §7.6.1, plus HTTP2-Settings for h2c upgrades). Keys are in
// canonical form (http.CanonicalHeaderKey).
var connectionHopByHopTokens = map[string]bool{
	"Close":               true,
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Http2-Settings":      true,
}

// maxLoggedConnectionToken caps how much of a rejected Connection token is
// written to the log.
const maxLoggedConnectionToken = 64

// rejectConnectionNamedHeaders rejects with 400 any request whose Connection
// header names something other than a hop-by-hop header.
//
// httputil.ReverseProxy removes every header named in Connection from the
// outbound request, after the middleware chain has run. Middlewares that
// inject headers (the upstream token, operator-configured headers) set them
// on the inbound request, so a client sending "Connection: X-Tenant-ID" or
// "Connection: Authorization" could otherwise have those injected headers
// removed before the request reaches the upstream.
//
// Rejecting is used instead of removing the named headers before the chain
// runs, because removal would also hide headers from middlewares that
// validate them only when present: "Origin: <disallowed>" together with
// "Connection: Origin" would then pass Origin validation. MCP clients and
// common intermediaries do not name end-to-end headers in Connection. Header
// forwarding cannot inject any of the allowed names (see
// middleware.RestrictedHeaders).
//
// This runs outermost, before any middleware.
func rejectConnectionNamedHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, value := range r.Header["Connection"] {
			for token := range strings.SplitSeq(value, ",") {
				token = textproto.TrimString(token)
				if token == "" || connectionHopByHopTokens[http.CanonicalHeaderKey(token)] {
					continue
				}
				// The token is caller-controlled and can be up to the
				// server's header size limit, so cap what is logged.
				logged := token
				if len(logged) > maxLoggedConnectionToken {
					logged = logged[:maxLoggedConnectionToken] + "..."
				}
				slog.Warn("rejecting request that names an end-to-end header in Connection",
					"header", logged,
					"method", r.Method,
					"path", r.URL.Path,
					"remote", r.RemoteAddr,
				)
				http.Error(w, "Connection header may only name hop-by-hop headers", http.StatusBadRequest)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// proxiedMethods are the HTTP methods methodGate lets through to the
// middleware chain and the backend. Matching is case-sensitive: Go forwards a
// method such as "get" verbatim, and middleware that key on the exact method
// (the authorization stream filter, for one) would not recognize it.
var proxiedMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodPost:    {},
	http.MethodDelete:  {},
	http.MethodOptions: {},
	http.MethodHead:    {},
}

// methodGate wraps a handler to reject, with 405 and an Allow header, every
// request whose method the proxied MCP transport has no use for:
//
//   - A method other than exactly GET, POST, DELETE, OPTIONS or HEAD. The
//     method is matched case-sensitively, so "get" is rejected rather than
//     forwarded as a method that middleware keyed on GET would not see.
//   - DELETE when the proxy fronts the legacy HTTP+SSE transport, which has no
//     session-termination request.
//   - GET, HEAD, and DELETE when the proxy is running stateless (--stateless)
//     or the request is tagged with the Modern (stateless-only)
//     MCP-Protocol-Version: neither has any protocol use for them, since
//     Modern is unary request/response over POST only.
//
// A backend that serves its event stream without checking the method would
// otherwise answer a rejected method with that stream, and the stream would
// reach the client without passing the middleware that act on GET streams.
//
// This check runs outermost, before auth and any other middleware: a method
// rejection needs no identity and reveals nothing auth-gated. It is
// deliberately header-only and never reads or otherwise touches r.Body, so it
// must not call mcp.ClassifyRevision (which requires a body) or consume the
// body in any way — doing so would break the body for downstream handlers.
//
// HEAD is blocked alongside GET in stateless mode because HEAD is semantically
// a GET without a response body; a server that cannot handle GET will not
// handle HEAD either.
//
// The gate wraps only the backend-forwarding handler. The local routes mounted
// beside it (prefix handlers, /health, /metrics and /.well-known/) keep their
// own method handling.
func (p *TransparentProxy) methodGate(next http.Handler) http.Handler {
	legacySSE := p.transportType == types.TransportTypeSSE.String()
	allowed := func() string {
		if legacySSE {
			return "GET, HEAD, POST, OPTIONS"
		}
		return "GET, HEAD, POST, DELETE, OPTIONS"
	}()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isModern := r.Header.Get("MCP-Protocol-Version") == mcp.MCPVersionModern
		postOnly := p.stateless || isModern
		isGateableMethod := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodDelete
		if isGateableMethod && postOnly {
			w.Header().Set("Allow", "POST, OPTIONS")
			http.Error(w, "method not allowed: server is stateless / stateless MCP revision (POST only)", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := proxiedMethods[r.Method]; !ok || (legacySSE && r.Method == http.MethodDelete) {
			// A caller can send this at request rate, so it is logged at DEBUG.
			slog.Debug("rejecting request with a method the proxy does not forward",
				"method", r.Method, "path", r.URL.Path)
			if postOnly {
				w.Header().Set("Allow", "POST, OPTIONS")
			} else {
				w.Header().Set("Allow", allowed)
			}
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}
