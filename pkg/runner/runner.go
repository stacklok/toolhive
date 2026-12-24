// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package runner provides functionality for running MCP servers
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/remote"
	authsecrets "github.com/stacklok/toolhive/pkg/auth/secrets"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	_ "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore" // registers Redis auth server storage
	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/config"
	ct "github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin" // registers runtimes
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/diagnostics"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/redisconfig/tlsload"
	"github.com/stacklok/toolhive/pkg/runtime"
	"github.com/stacklok/toolhive/pkg/secrets"
	"github.com/stacklok/toolhive/pkg/state"
	"github.com/stacklok/toolhive/pkg/state/importtx"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/transport"
	headerfwd "github.com/stacklok/toolhive/pkg/transport/middleware"
	"github.com/stacklok/toolhive/pkg/transport/session"
	sessionredis "github.com/stacklok/toolhive/pkg/transport/session/redisstore"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads/statuses"
)

// ErrContainerExitedRestartNeeded is returned when a container exits and needs to be restarted
var ErrContainerExitedRestartNeeded = errors.New("container exited, restart needed")

// ErrWorkloadSetupFailed is returned when deploying the workload container fails
// before the transport starts. Callers can distinguish setup failures (which
// rely on the runtime's own deployment rollback) from post-start exits.
var ErrWorkloadSetupFailed = errors.New("failed to set up workload")

// probeProtocolVersion is the MCP protocol revision the readiness probe advertises
// in the JSON-RPC params.protocolVersion of its initialize handshake.
//
// It is deliberately pinned to 2025-11-25 rather than tracking
// mcp.LATEST_PROTOCOL_VERSION, because this probe uses initialize. The final
// 2026-07-28 revision removes initialize (replaced by server/discover and
// per-request _meta, SEP-2575), so sending initialize with a 2026-07-28 version
// would be internally inconsistent. This readiness probe does not yet support
// Modern requests; that would require a server/discover probe with the required
// Mcp-Method/Mcp-Name headers and a fallback to initialize for older backends.
// Pinning here keeps the probe's method and version consistent regardless of
// what the SDK later declares "latest".
//
// The value is sent only in the request body, NOT as an MCP-Protocol-Version
// header: for this 2025-11-25 initialize handshake, the spec scopes that header
// to requests made AFTER initialization (carrying the negotiated version), and
// requires a server to reject an unsupported header value with HTTP 400. Sending
// it on the initialize request itself would let a backend that only supports an
// older revision 400 the probe — a false "not-ready" — whereas body-based version
// negotiation degrades gracefully (the server answers HTTP 200 with its own
// supported version).
const probeProtocolVersion = "2025-11-25"

// Runner is responsible for running an MCP server with the provided configuration
type Runner struct {
	// Config is the configuration for the runner
	Config *RunConfig

	// telemetryProvider is the OpenTelemetry provider for cleanup
	telemetryProvider *telemetry.Provider

	// supportedMiddleware is a map of supported middleware types to their factory functions.
	supportedMiddleware map[string]types.MiddlewareFactory

	// middlewares is a slice of created middleware instances for cleanup
	middlewares []types.Middleware

	// namedMiddlewares is a slice of named middleware to apply to the transport
	namedMiddlewares []types.NamedMiddleware

	// authInfoHandler is the authentication info handler set by auth middleware
	authInfoHandler http.Handler

	// prometheusHandler is the Prometheus metrics handler set by telemetry middleware
	prometheusHandler http.Handler

	// diagnosticsServer serves the Prometheus /metrics endpoint on its own
	// listener, keeping it off the application listener where it would bypass
	// the middleware chain. Nil unless the metrics path is enabled.
	diagnosticsServer *diagnostics.Server

	statusManager statuses.StatusManager

	// statusMu serializes the status writes made by transport callbacks with
	// the read-then-write that marks the workload running, so a status set by
	// a callback is never overwritten on the strength of a stale read.
	statusMu sync.Mutex

	// authenticatedTokenSource is the wrapped token source for remote workloads with authentication monitoring
	authenticatedTokenSource *auth.MonitoredTokenSource

	// monitoringCtx is the context for background authentication monitoring
	// It is cancelled during Cleanup() to stop monitoring
	monitoringCtx    context.Context
	monitoringCancel context.CancelFunc

	// embeddedAuthServer is the embedded OAuth/OIDC authorization server.
	// Only initialized when Config.EmbeddedAuthServerConfig is set.
	embeddedAuthServer *authserverrunner.EmbeddedAuthServer

	// authServerAuditor writes the embedded auth server's audit events. It is
	// built from Config.AuditConfig, so it is nil when audit is off or there
	// is no embedded auth server, and it is closed after the server.
	authServerAuditor *audit.AuthServerAuditor

	// upstreamTokenReader provides read-only access to upstream tokens for
	// identity enrichment in auth middleware. Set when the embedded auth
	// server is initialized in Run().
	// Nil when no embedded auth server is configured.
	upstreamTokenReader upstreamtoken.TokenReader

	// keyProvider provides in-process JWKS key lookups from the embedded
	// auth server, eliminating self-referential HTTP calls.
	// Nil when no embedded auth server is configured.
	keyProvider keys.PublicKeyProvider
}

// statusManagerAdapter adapts statuses.StatusManager to auth.StatusUpdater interface
type statusManagerAdapter struct {
	sm statuses.StatusManager
}

func (a *statusManagerAdapter) SetWorkloadStatus(
	ctx context.Context,
	workloadName string,
	status rt.WorkloadStatus,
	reason string,
) error {
	slog.Debug("setting workload status", "workload", workloadName, "status", status, "reason", reason)
	return a.sm.SetWorkloadStatus(ctx, workloadName, status, reason)
}

// NewRunner creates a new Runner with the provided configuration
func NewRunner(runConfig *RunConfig, statusManager statuses.StatusManager) *Runner {
	return &Runner{
		Config:              runConfig,
		statusManager:       statusManager,
		supportedMiddleware: GetSupportedMiddlewareFactories(),
	}
}

// AddMiddleware adds a middleware instance and its function to the runner with a name
func (r *Runner) AddMiddleware(name string, middleware types.Middleware) {
	r.middlewares = append(r.middlewares, middleware)
	r.namedMiddlewares = append(r.namedMiddlewares, types.NamedMiddleware{
		Name:     name,
		Function: middleware.Handler(),
	})
}

// SetAuthInfoHandler sets the authentication info handler
func (r *Runner) SetAuthInfoHandler(handler http.Handler) {
	r.authInfoHandler = handler
}

// SetPrometheusHandler sets the Prometheus metrics handler
func (r *Runner) SetPrometheusHandler(handler http.Handler) {
	r.prometheusHandler = handler
}

// GetConfig returns a config interface for middleware to access runner configuration
func (r *Runner) GetConfig() types.RunnerConfig {
	return r.Config
}

// GetUpstreamTokenReader returns the UpstreamTokenReader for identity
// enrichment in the auth middleware. Returns nil if no embedded auth
// server is configured.
func (r *Runner) GetUpstreamTokenReader() upstreamtoken.TokenReader {
	return r.upstreamTokenReader
}

// GetKeyProvider returns the embedded auth server's public key provider
// for in-process JWKS key lookups. Returns nil if no embedded auth server
// is configured.
func (r *Runner) GetKeyProvider() keys.PublicKeyProvider {
	return r.keyProvider
}

// GetName returns the name of the mcp-service from the runner config (implements types.RunnerConfig)
func (c *RunConfig) GetName() string {
	return c.Name
}

// GetPort returns the port from the runner config (implements types.RunnerConfig)
func (c *RunConfig) GetPort() int {
	return c.Port
}

// GetAuditConfig returns the run's audit configuration, nil when audit is not
// configured: the setting that adds the audit middleware to the chain. Other
// middleware read it through types.MiddlewareRunner.GetConfig to write the audit
// events they produce themselves to the same destination, under the same
// event filter, as the audit middleware.
func (c *RunConfig) GetAuditConfig() *audit.Config {
	return c.AuditConfig
}

// parseProxyTimeout parses an optional Go duration string from RunConfig. An
// empty string yields 0, which the proxy treats as "use the package default".
// Negative durations and unparsable values are rejected.
func parseProxyTimeout(name, value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", name, value, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s must be non-negative, got %s", name, d)
	}
	return d, nil
}

// Run runs the MCP server with the provided configuration
//
//nolint:gocyclo // This function is complex but manageable
func (r *Runner) Run(ctx context.Context) error {
	// Validate serialized RunConfig input before any provider or runtime work.
	// The builder and middleware helper repeat this check at their own boundaries.
	if r.Config.MaxRequestBodySize < 0 {
		return fmt.Errorf("max_request_body_size must be non-negative, got %d", r.Config.MaxRequestBodySize)
	}

	// Resolve session TTL once so both the transport proxy and Redis storage use
	// the same effective value, rather than each applying their own zero-fallback
	// independently. SessionTTL is stored as a Go duration string so the
	// runconfig wire format does not depend on nanosecond integers.
	effectiveSessionTTL := session.DefaultSessionTTL
	if r.Config.SessionTTL != "" {
		parsed, err := time.ParseDuration(r.Config.SessionTTL)
		if err != nil {
			return fmt.Errorf("invalid session_ttl %q: %w", r.Config.SessionTTL, err)
		}
		if parsed < 0 {
			return fmt.Errorf("session_ttl must be non-negative, got %s", parsed)
		}
		if parsed > 0 {
			effectiveSessionTTL = parsed
		}
	}

	// Resolve the proxy HTTP server read timeout. Empty/zero means "use the proxy
	// default"; the proxy option ignores non-positive values.
	proxyReadTimeout, parseErr := parseProxyTimeout("proxy_read_timeout", r.Config.ProxyReadTimeout)
	if parseErr != nil {
		return parseErr
	}

	// Resolve the Redis session key prefix before the workload is deployed, so a
	// runner that cannot scope its session keys refuses to start without having
	// created the backend first.
	sessionKeyPrefix, prefixErr := redisSessionKeyPrefix(r.Config)
	if prefixErr != nil {
		return prefixErr
	}

	// Create transport with runtime
	transportConfig := types.Config{
		Type:                     r.Config.Transport,
		ProxyPort:                r.Config.Port,
		TargetPort:               r.Config.TargetPort,
		Host:                     effectiveBindHost(r.Config),
		TargetHost:               r.Config.TargetHost,
		Deployer:                 r.Config.Deployer,
		Debug:                    r.Config.Debug,
		TrustProxyHeaders:        r.Config.TrustProxyHeaders,
		StrictProtocolValidation: r.Config.StrictProtocolValidation,
		EndpointPrefix:           r.Config.EndpointPrefix,
		SessionTTL:               effectiveSessionTTL,
		ReadTimeout:              proxyReadTimeout,
		StripConsentCookie:       r.Config.EmbeddedAuthServerConfig != nil,
	}

	// Set proxy mode for stdio transport
	transportConfig.ProxyMode = r.Config.ProxyMode

	// Process secrets before middleware population so that resolved values
	// (e.g., header forward secrets) are available to middleware factories.
	hasRegularSecrets := len(r.Config.Secrets) > 0
	hasRemoteAuthSecret := r.Config.RemoteAuthConfig != nil &&
		(r.Config.RemoteAuthConfig.ClientSecret != "" || r.Config.RemoteAuthConfig.BearerToken != "")
	hasHeaderForwardSecrets := r.Config.HeaderForward != nil && len(r.Config.HeaderForward.AddHeadersFromSecret) > 0

	slog.Debug("secret processing check",
		"has_regular_secrets", hasRegularSecrets,
		"has_remote_auth_secret", hasRemoteAuthSecret,
		"has_header_forward_secrets", hasHeaderForwardSecrets)
	if hasRemoteAuthSecret {
		if r.Config.RemoteAuthConfig.ClientSecret != "" {
			slog.Debug("remote auth config has client secret configured")
		}
		if r.Config.RemoteAuthConfig.BearerToken != "" {
			slog.Debug("remote auth config has bearer token configured")
		}
	}

	if hasRegularSecrets || hasRemoteAuthSecret || hasHeaderForwardSecrets {
		slog.Debug("calling WithSecrets to process secrets")
		cfgprovider := config.NewDefaultProvider()
		cfg := cfgprovider.GetConfig()

		providerType, err := cfg.Secrets.GetProviderType()
		if err != nil {
			return fmt.Errorf("error determining secrets provider type: %w", err)
		}

		systemProvider, err := secrets.CreateProvider(providerType, secrets.WithScope(secrets.ScopeWorkloads))
		if err != nil {
			return fmt.Errorf("error instantiating system secret manager: %w", err)
		}
		userProvider, err := secrets.CreateProvider(providerType, secrets.WithUserFacing())
		if err != nil {
			return fmt.Errorf("error instantiating user secret manager: %w", err)
		}

		// Process secrets (including RemoteAuthConfig and header forward secret resolution)
		if _, err = r.Config.WithSecrets(ctx, systemProvider, userProvider); err != nil {
			return err
		}
	}

	// Populate default middlewares from config fields if not already populated.
	// This runs after WithSecrets so resolved values are available.
	if len(r.Config.MiddlewareConfigs) == 0 {
		if err := PopulateMiddlewareConfigs(r.Config); err != nil {
			return fmt.Errorf("failed to populate middleware configs: %w", err)
		}
	} else {
		// MiddlewareConfigs was pre-populated (e.g., by WithMiddlewareFromFlags).
		// Header forward is appended here (consistent with PopulateMiddlewareConfigs
		// which also places it at the end) after secret resolution, because
		// secret-backed header values are not available at builder time.
		var err error
		r.Config.MiddlewareConfigs, err = addHeaderForwardMiddleware(r.Config.MiddlewareConfigs, r.Config)
		if err != nil {
			return fmt.Errorf("failed to add header forward middleware: %w", err)
		}
	}

	if err := canonicalizeOIDCMiddlewareConfig(r.Config); err != nil {
		return fmt.Errorf("invalid OIDC middleware configuration: %w", err)
	}

	if err := validateCredentialStrippingMiddleware(r.Config.MiddlewareConfigs, r.Config); err != nil {
		return fmt.Errorf("invalid credential stripping middleware configuration: %w", err)
	}
	if err := validateSharedCredentialMiddleware(r.Config.MiddlewareConfigs, r.Config); err != nil {
		return fmt.Errorf("invalid shared credential middleware configuration: %w", err)
	}

	// Origin-header validation (DNS-rebinding protection per MCP 2025-11-25
	// §"Security Warning") is wired here, after both middleware-population
	// paths, because it is the single place where Host/Port/AllowedOrigins are
	// fully resolved: the CLI builder (WithMiddlewareFromFlags) defers port
	// resolution to validateConfig, so the effective port is not known at
	// builder time.
	var err error
	r.Config.MiddlewareConfigs, err = prependOriginMiddleware(r.Config.MiddlewareConfigs, r.Config)
	if err != nil {
		return fmt.Errorf("failed to add origin middleware: %w", err)
	}

	// Body-size limit is always the outermost middleware, regardless of how the
	// chain was assembled (PopulateMiddlewareConfigs above, or WithMiddlewareFromFlags
	// which pre-populates the slice and takes the else branch). Existing body-limit
	// entries are replaced so the typed RunConfig value is authoritative.
	r.Config.MiddlewareConfigs, err = addBodyLimitMiddleware(
		r.Config.MiddlewareConfigs,
		r.Config.MaxRequestBodySize,
	)
	if err != nil {
		return fmt.Errorf("failed to add body limit middleware: %w", err)
	}

	// Initialize embedded auth server if configured.
	// This must happen before middleware creation so that the upstream token
	// service is available to middleware factories (e.g., upstreamswap).
	if r.Config.EmbeddedAuthServerConfig != nil {
		// Proxy runner supports only single-upstream configs; multi-upstream
		// requires VirtualMCPServer.
		if len(r.Config.EmbeddedAuthServerConfig.Upstreams) > 1 {
			return fmt.Errorf(
				"proxy runner does not support multiple upstream providers (found %d); "+
					"use VirtualMCPServer for multi-upstream deployments",
				len(r.Config.EmbeddedAuthServerConfig.Upstreams),
			)
		}

		if r.Config.OIDCConfig == nil || strings.TrimSpace(r.Config.OIDCConfig.Audience) == "" {
			return errors.New(
				"embedded authorization server requires an OIDC audience (oidc_config.audience): " +
					"the token validator needs it to admit tokens the embedded server minted",
			)
		}

		if err := r.newEmbeddedAuthServer(ctx); err != nil {
			return err
		}
		defer r.closeEmbeddedAuthServer()
		slog.Debug("embedded authorization server initialized")

		// Create the upstream token service eagerly now that the auth server exists.
		// IDPTokenStorage is guaranteed non-nil after successful construction.
		// UpstreamTokenRefresher may be nil if no upstream IDP is configured;
		// InProcessService handles this gracefully (returns ErrNoRefreshToken).
		stor := r.embeddedAuthServer.IDPTokenStorage()
		refresher := r.embeddedAuthServer.UpstreamTokenRefresher()
		r.upstreamTokenReader = upstreamtoken.NewInProcessService(stor, refresher)

		// Expose key provider for in-process JWKS lookups (avoids self-referential HTTP)
		r.keyProvider = r.embeddedAuthServer.KeyProvider()

		// Mount auth server routes at specific prefixes to avoid conflicts with MCP endpoints
		// (e.g., /.well-known/oauth-protected-resource is an MCP endpoint, not auth server)
		transportConfig.PrefixHandlers = r.embeddedAuthServer.Routes()
	}

	// A middleware such as audit can hold a process-wide resource, like a
	// shared log file handle, that stays held until it is closed. Until the
	// transport serves through the middlewares, a failed Run releases them
	// here. Afterwards stopMCPServer releases them through Cleanup, or the
	// doneCh branch below does once the container has exited; a return while
	// the transport still serves leaves them open under it.
	transportStarted := false
	defer func() {
		if !transportStarted {
			// closeMiddlewares logs each failure itself.
			_ = r.closeMiddlewares()
		}
	}()

	// Create middleware from the MiddlewareConfigs instances in the RunConfig.
	for _, middlewareConfig := range r.Config.MiddlewareConfigs {
		// First, get the correct factory function for the middleware type.
		factory, ok := r.supportedMiddleware[middlewareConfig.Type]
		if !ok {
			return fmt.Errorf("unsupported middleware type: %s", middlewareConfig.Type)
		}

		// Create the middleware instance using the factory function.
		// The factory will add the middleware to the runner and handle any special configuration.
		if err := factory(&middlewareConfig, r); err != nil {
			return fmt.Errorf("failed to create middleware of type %s: %w", middlewareConfig.Type, err)
		}
	}

	// Set all named middleware and handlers on transport config
	transportConfig.Middlewares = r.namedMiddlewares
	transportConfig.AuthInfoHandler = r.authInfoHandler

	if err := r.startEmbeddedAuthServerListener(); err != nil {
		return err
	}

	// Metrics are served on a dedicated diagnostics listener so access can be
	// restricted by port; see pkg/diagnostics.
	if err := r.startDiagnosticsServer(); err != nil {
		return err
	}

	// During the deprecation window /metrics is ALSO served on the transport port,
	// so an existing scrape configuration keeps working while it is moved. Handing
	// the handler to the transport is what mounts it there; leaving it nil is what
	// keeps the proxies from mounting it at all. See
	// telemetry.DefaultMetricsOnTransportPort for the cutover.
	if mountPrometheusHandlerOnTransportPort(r.prometheusHandler, r.Config.TelemetryConfig) {
		transportConfig.PrometheusHandler = r.prometheusHandler
		slog.Warn("serving prometheus metrics on the transport port as well as the diagnostics port; "+
			"this is deprecated and the transport-port copy will be removed; see #6384 for the timeline. "+
			"Move scrapers to the "+
			"diagnostics address logged above, then set metricsOnTransportPort: false to verify",
			"transport_port", r.Config.Port)
	}

	// Release the listener on every exit from Run, not just the happy path.
	// Cleanup runs only via stopMCPServer, which several paths skip: the early
	// error returns below, and the graceful container-exit branch that returns
	// nil after the transport already stopped. Leaking here would strand a
	// goroutine and a bound port, and under workloads.Manager's restart loop each
	// attempt would strand another and push the next onto a different port —
	// silently breaking the scrape target this change exists to stabilise.
	//
	// A duplicate stop is harmless: stopDiagnosticsServer is nil-safe and
	// idempotent, so the paths that do reach Cleanup are unaffected.
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), diagnosticsStopTimeout)
		defer cancel()
		if err := r.stopDiagnosticsServer(stopCtx); err != nil {
			slog.Warn("failed to stop diagnostics server", "error", err)
		}
	}()

	// Set up the transport
	slog.Debug("setting up transport", "transport", r.Config.Transport)

	// Prepare transport options based on workload type
	var transportOpts []transport.Option
	var setupResult *runtime.SetupResult

	// Check policy gate before creating the server (applies to both local and remote)
	if err := ActivePolicyGate().CheckCreateServer(ctx, r.Config); err != nil {
		return fmt.Errorf("server creation blocked by policy: %w", err)
	}

	if r.Config.RemoteURL == "" {
		// For local workloads, deploy the container using runtime.Setup first
		var scalingConfig *rt.ScalingConfig
		if r.Config.ScalingConfig != nil {
			scalingConfig = &rt.ScalingConfig{
				BackendReplicas: r.Config.ScalingConfig.BackendReplicas,
			}
		}
		result, err := runtime.Setup(
			ctx,
			r.Config.Transport,
			r.Config.Deployer,
			r.Config.ContainerName,
			r.Config.Image,
			r.Config.CmdArgs,
			r.Config.EnvVars,
			r.Config.ContainerLabels,
			r.Config.PermissionProfile,
			r.Config.K8sPodTemplatePatch,
			r.Config.IsolateNetwork,
			r.Config.AllowDockerGateway,
			r.Config.ReadOnlyRootfs,
			r.Config.IgnoreConfig,
			effectiveBindHost(r.Config),
			r.Config.TargetPort,
			r.Config.TargetHost,
			r.Config.Publish,
			scalingConfig,
			r.Config.MCPServerGeneration,
		)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrWorkloadSetupFailed, err)
		}
		setupResult = result
		transportConfig.IngressToken = setupResult.IngressToken

		// Configure the transport with the setup results using options
		transportOpts = append(transportOpts,
			transport.WithContainerName(setupResult.ContainerName),
			transport.WithContainerBaseName(r.Config.BaseName),
		)
		if setupResult.TargetURI != "" {
			transportOpts = append(transportOpts, transport.WithTargetURI(setupResult.TargetURI))
		}
	}

	// When Redis session storage is configured, create a Redis-backed session store
	// so sessions are shared across proxy replicas instead of being pod-local.
	if r.Config.ScalingConfig != nil && r.Config.ScalingConfig.SessionRedis != nil {
		redisCfg := r.Config.ScalingConfig.SessionRedis
		tlsCfg, err := tlsload.Load(redisCfg.TLS)
		if err != nil {
			return fmt.Errorf("redis session storage TLS configuration: %w", err)
		}
		storage, err := sessionredis.NewRedisStorage(ctx, redisconn.Config{
			Addr:     redisCfg.Address,
			Password: os.Getenv(session.RedisPasswordEnvVar),
			DB:       int(redisCfg.DB),
			TLS:      tlsCfg,
		}, sessionKeyPrefix, effectiveSessionTTL)
		if err != nil {
			return fmt.Errorf("failed to create Redis session storage: %w", err)
		}
		slog.Info("using Redis session storage",
			"store", redisCfg.Address,
			"address", redisCfg.Address,
			"db", redisCfg.DB,
			"key_prefix", sessionKeyPrefix,
		)
		transportConfig.SessionStorage = storage
	}

	// Create transport with options
	transportHandler, err := transport.NewFactory().Create(transportConfig, transportOpts...)
	if err != nil {
		return fmt.Errorf("failed to create transport: %w", err)
	}

	// For remote MCP servers, set the remote URL on HTTP transports
	if r.Config.RemoteURL != "" {
		transportHandler.SetRemoteURL(r.Config.RemoteURL)

		// Handle remote authentication if configured
		tokenSource, err := r.handleRemoteAuthentication(ctx)
		if err != nil {
			return fmt.Errorf("failed to authenticate to remote server: %w", err)
		}

		// Wrap the token source with authentication monitoring for remote workloads
		if tokenSource != nil {
			// Create a child context for monitoring that can be cancelled during cleanup
			r.monitoringCtx, r.monitoringCancel = context.WithCancel(ctx)
			// Create adapter to bridge statuses.StatusManager to auth.StatusUpdater
			adapter := &statusManagerAdapter{sm: r.statusManager}

			// Capture the upstream issuer and resolved client_id so the DCR
			// remediation warning emitted by isTransientNetworkError on a
			// permanent 4xx (indicating a stale RFC 7591 registration)
			// carries enough context for an operator to identify which
			// upstream AS + client_id to re-register. Precedence (cached
			// CIMD > cached DCR > static) lives next to
			// resolveClientCredentials in pkg/auth/remote so both call
			// sites stay in sync.
			upstream, clientID := r.Config.RemoteAuthConfig.LogContext()

			r.authenticatedTokenSource = auth.NewMonitoredTokenSource(
				r.monitoringCtx,
				tokenSource,
				r.Config.BaseName,
				upstream,
				clientID,
				adapter,
			)
			tokenSource = r.authenticatedTokenSource
			r.authenticatedTokenSource.StartBackgroundMonitoring()
		}

		// Set the token source on the transport
		transportHandler.SetTokenSource(tokenSource)

		// Set the health check callbacks for remote servers
		transportHandler.SetOnHealthCheckFailed(r.markRemoteUnhealthy)
		transportHandler.SetOnHealthCheckRecovered(r.markRemoteRecovered)

		// Set the unauthorized response callback for bearer token authentication
		errorMsg := "Bearer token authentication failed. Please restart the server with a new token"
		transportHandler.SetOnUnauthorizedResponse(func() {
			slog.Warn("received 401 Unauthorized response for remote server, marking as unauthenticated", "server", r.Config.BaseName)
			// Use Background context for status update callback - this is triggered by 401 response
			// and is independent of any request context. The callback is fired asynchronously
			// and needs its own lifecycle separate from the transport's parent context.
			if _, err := r.transitionWorkloadStatus(
				context.Background(),
				nil,
				rt.WorkloadStatusUnauthenticated,
				errorMsg,
			); err != nil {
				slog.Error("failed to update workload status", "error", err)
			}
		})
	}

	// Configure stateless mode if requested. Stateless mode applies to any
	// streamable-HTTP server (remote or local container) where the upstream
	// only accepts POST and does not support SSE-based sessions.
	if r.Config.Stateless {
		httpT, ok := transportHandler.(*transport.HTTPTransport)
		if !ok {
			return fmt.Errorf("--stateless requires streamable-HTTP or SSE transport, got %T", transportHandler)
		}
		httpT.SetStateless(true)
	}

	// Start the transport (which also starts the container and monitoring)
	slog.Debug("starting transport", "transport", r.Config.Transport, "container", r.Config.ContainerName)
	if err := transportHandler.Start(ctx); err != nil {
		return fmt.Errorf("failed to start transport: %w", err)
	}
	transportStarted = true

	slog.Debug("mcp server started successfully", "container", r.Config.ContainerName)

	// Wait for the MCP server to accept initialize requests before updating client configurations.
	// This prevents timing issues where clients try to connect before the server is fully ready.
	// We repeatedly call initialize until it succeeds (up to 5 minutes).
	// Note: We skip this check for pure STDIO transport because STDIO servers may reject
	// multiple initialize calls (see #1982).
	transportType := labels.GetTransportType(r.Config.ContainerLabels)
	serverURL := transport.GenerateMCPServerURL(
		transportType,
		string(r.Config.ProxyMode),
		effectiveProxyAccessHost(r.Config),
		r.Config.Port,
		r.Config.ContainerName,
		r.Config.RemoteURL)

	// Only wait for initialization on non-STDIO transports
	// STDIO servers communicate directly via stdin/stdout and calling initialize multiple times
	// can cause issues as the behavior is not specified by the MCP spec
	if transportType != "stdio" {
		// Repeatedly try calling initialize until it succeeds (up to 5 minutes)
		// Some servers (like mcp-optimizer) can take significant time to start up.
		// When OIDC auth is configured, the local proxy rejects the unauthenticated
		// probe with 401/403, which still indicates the server is ready.
		authExpected := r.Config.OIDCConfig != nil
		if err := waitForInitializeSuccess(ctx, serverURL, transportType, authExpected, 5*time.Minute); err != nil {
			slog.Warn("initialize not successful, but continuing", "error", err)
			// Continue anyway to maintain backward compatibility, but log a warning
		}
	} else {
		slog.Debug("skipping initialize check for STDIO transport")
	}

	// Update client configurations with the MCP server URL.
	// Note that this function checks the configuration to determine which
	// clients should be updated, if any.
	clientManager, err := client.NewManager(ctx)
	if err != nil {
		slog.Warn("failed to create client manager", "error", err)
	} else {
		if err := clientManager.AddServerToClients(ctx, r.Config.ContainerName, serverURL, transportType, r.Config.Group); err != nil {
			slog.Warn("failed to add server to client configurations", "error", err)
		}
	}

	// Define a function to stop the MCP server
	stopMCPServer := func(reason string) {
		// Use Background context for cleanup operations. The parent context may already be
		// cancelled when this cleanup function runs (e.g., on graceful shutdown or context
		// cancellation). We need a fresh context with its own timeout to ensure cleanup
		// operations complete successfully regardless of the parent context state.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 1*time.Minute)
		defer cleanupCancel()
		slog.Debug("stopping MCP server", "reason", reason)

		// Stop the transport (which also stops the container, monitoring, and handles removal)
		slog.Debug("stopping transport", "transport", r.Config.Transport)
		if err := transportHandler.Stop(cleanupCtx); err != nil {
			slog.Warn("failed to stop transport", "error", err)
		}

		// Cleanup telemetry provider
		if err := r.Cleanup(cleanupCtx); err != nil {
			slog.Warn("failed to cleanup telemetry", "error", err)
		}

		// Remove the PID file if it exists. Use PID-guarded reset so that a
		// dying process does not clobber the PID of a replacement process that
		// started in the meantime (e.g. during thv rm + thv run).
		if err := r.statusManager.ResetWorkloadPIDIfMatch(cleanupCtx, r.Config.BaseName, os.Getpid()); err != nil {
			slog.Warn("failed to reset workload PID", "container", r.Config.ContainerName, "error", err)
		}

		slog.Debug("mcp server stopped", "container", r.Config.ContainerName)
	}

	if err := r.statusManager.SetWorkloadPID(ctx, r.Config.BaseName, os.Getpid()); err != nil {
		slog.Warn("failed to set workload PID", "error", err)
	}

	if process.IsDetached() {
		// We're a detached process running in foreground mode
		// Write the PID to a file so the stop command can kill the process
		slog.Info("running as detached process", "pid", os.Getpid())
	} else {
		// Notify that user that the workload has started successfully when using --foreground
		slog.Info("workload started successfully, press Ctrl+C to stop")
	}

	// Create a done channel to signal when the server has been stopped
	doneCh := make(chan struct{})

	// Start a goroutine to monitor the transport's running state
	go func() {
		for {
			// Safely check if transportHandler is nil
			if transportHandler == nil {
				slog.Debug("transport handler is nil, exiting monitoring routine")
				close(doneCh)
				return
			}

			// Check if the transport is still running
			running, err := transportHandler.IsRunning()
			if err != nil {
				slog.Error("error checking transport status", "error", err)
				// Don't exit immediately on error, try again after pause
				time.Sleep(1 * time.Second)
				continue
			}
			if !running {
				// Transport is no longer running (container exited or was stopped)
				slog.Warn("transport is no longer running, attempting automatic restart")
				close(doneCh)
				return
			}

			// Sleep for a short time before checking again
			time.Sleep(1 * time.Second)
		}
	}()

	// At this point, we can consider the workload started successfully.
	// However, we should preserve a status a transport callback already set:
	// - unauthenticated: bearer token authentication failed during initialization
	// - unhealthy: health checks failed before waitForInitializeSuccess returned;
	//   the health check loop owns the move back to running
	if _, err := r.transitionWorkloadStatus(ctx, keepStatusOnStartup, rt.WorkloadStatusRunning, ""); err != nil {
		// If we can't set the status to `running` - treat it as a fatal error.
		return fmt.Errorf("failed to set workload status: %w", err)
	}
	// Mark any pending --from-config import transaction owned by this process
	// as committed so later shutdowns or operational errors cannot roll back a
	// workload that already started successfully.
	importtx.Commit(r.Config.BaseName)

	// Wait for either a signal or the done channel to be closed
	select {
	case <-ctx.Done():
		stopMCPServer("Context cancelled")
	case <-doneCh:
		// The transport has already been stopped (likely by the container exit),
		// so nothing serves through the middlewares any more. Release them: on a
		// restart the caller builds a new Runner with its own. closeMiddlewares
		// logs each failure itself.
		_ = r.closeMiddlewares()

		// Remove the old PID from the state file. Use PID-guarded reset to
		// avoid clobbering a replacement process's PID.
		if err := r.statusManager.ResetWorkloadPIDIfMatch(ctx, r.Config.BaseName, os.Getpid()); err != nil {
			slog.Warn("failed to reset workload PID", "workload", r.Config.BaseName, "error", err)
		}

		// Preserve an explicit removal signal from the container monitor so an
		// externally deleted container is not recreated even if another workload
		// shares an overlapping name.
		containerRemoved := false
		if removalReporter, ok := transportHandler.(interface{ WasContainerRemoved() bool }); ok {
			containerRemoved = removalReporter.WasContainerRemoved()
		}

		// Check if workload still exists (using status manager and runtime)
		// If it doesn't exist, it was removed - clean up client config
		// If it exists, it exited unexpectedly - signal restart needed
		exists := false
		var checkErr error
		if !containerRemoved {
			exists, checkErr = r.doesWorkloadExist(ctx, r.Config.BaseName)
		}
		if checkErr != nil {
			slog.Warn("failed to check if workload exists", "error", checkErr)
			// Assume restart needed if we can't check
		} else if !exists {
			// Workload doesn't exist in `thv ls` - it was removed
			slog.Debug("Workload no longer exists, removing from client configurations",
				"workload", r.Config.BaseName)
			clientManager, clientErr := client.NewManager(ctx)
			if clientErr == nil {
				removeErr := clientManager.RemoveServerFromClients(
					ctx,
					r.Config.ContainerName,
					r.Config.Group,
				)
				if removeErr != nil {
					slog.Warn("failed to remove from client config", "error", removeErr)
				} else {
					slog.Debug("Successfully removed from client configurations",
						"container", r.Config.ContainerName)
				}
			}
			slog.Debug("MCP server stopped and cleaned up", "container", r.Config.ContainerName)
			return nil // Exit gracefully, no restart
		}

		// Workload still exists - signal restart needed
		slog.Debug("MCP server stopped, restart needed", "container", r.Config.ContainerName)
		return ErrContainerExitedRestartNeeded
	}

	return nil
}

// doesWorkloadExist checks if a workload exists in the status manager and runtime.
// For remote workloads, it trusts the status manager.
// For container workloads, it verifies the container exists in the runtime.
func (r *Runner) doesWorkloadExist(ctx context.Context, workloadName string) (bool, error) {
	// Check if workload exists by trying to get it from status manager
	workload, err := r.statusManager.GetWorkload(ctx, workloadName)
	if err != nil {
		if errors.Is(err, rt.ErrWorkloadNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("failed to check if workload exists: %w", err)
	}

	// If remote workload, check if it should exist
	if workload.Remote {
		// For remote workloads, trust the status manager
		return workload.Status != rt.WorkloadStatusError, nil
	}

	// For container workloads, verify the container actually exists in the runtime.
	backend, err := r.resolveWorkloadRuntime(ctx)
	if err != nil {
		slog.Warn("Failed to create runtime to check container existence", "error", err)
		// Fall back to status manager only
		return workload.Status != rt.WorkloadStatusError, nil
	}

	if err := r.inspectWorkloadContainer(ctx, backend, workloadName); err != nil {
		if errors.Is(err, rt.ErrWorkloadNotFound) || rt.IsContainerNotFound(err) {
			// Container doesn't exist
			slog.Debug("Container not found in runtime", "workload", workloadName, "error", err)
			return false, nil
		}
		return false, fmt.Errorf("failed to inspect workload: %w", err)
	}

	// Container exists (may be running or stopped)
	return true, nil
}

// resolveWorkloadRuntime returns the runtime owning this workload, reusing
// r.Config.Deployer when it already implements rt.Runtime.
func (r *Runner) resolveWorkloadRuntime(ctx context.Context) (rt.Runtime, error) {
	if backend, ok := r.Config.Deployer.(rt.Runtime); ok {
		return backend, nil
	}
	factory := ct.NewFactory()
	if r.Config.ContainerRuntime != "" {
		return factory.CreateWithRuntimeName(ctx, r.Config.ContainerRuntime)
	}
	return factory.Create(ctx)
}

// inspectWorkloadContainer checks whether this workload's exact container still
// exists in backend. When backend supports ExactContainerRuntime and ContainerName
// is known, it inspects by exact container ID + expected basename so an externally
// removed container cannot accidentally match another workload with an overlapping name.
func (r *Runner) inspectWorkloadContainer(ctx context.Context, backend rt.Runtime, workloadName string) error {
	if exactRT, hasExact := backend.(rt.ExactContainerRuntime); hasExact && r.Config.ContainerName != "" {
		_, err := exactRT.GetContainerInfoByID(ctx, r.Config.ContainerName, workloadName)
		return err
	}
	info, err := backend.GetWorkloadInfo(ctx, workloadName)
	if err != nil {
		return err
	}
	if r.Config.ContainerName != "" && info.Name != "" && info.Name != r.Config.ContainerName {
		return rt.ErrWorkloadNotFound
	}
	return nil
}

// handleRemoteAuthentication handles authentication for remote MCP servers
func (r *Runner) handleRemoteAuthentication(ctx context.Context) (oauth2.TokenSource, error) {
	if r.Config.RemoteAuthConfig == nil {
		return nil, nil
	}

	// Get the secret manager for token storage
	secretManager, err := authsecrets.GetSecretsManager()
	if err != nil {
		// Secret manager not available - log warning but continue
		// OAuth will work but tokens won't be persisted across restarts
		slog.Warn("Secret manager not available, OAuth tokens will not be persisted", "error", err)
	}

	// Create remote authentication handler
	authHandler := remote.NewHandler(r.Config.RemoteAuthConfig)

	// Set the secret provider for retrieving cached tokens
	if secretManager != nil {
		authHandler.SetSecretProvider(secretManager)
	}

	// Set up token persister to save tokens across restarts
	if secretManager != nil {
		authHandler.SetTokenPersister(func(refreshToken string, expiry time.Time) error {
			return r.persistRefreshToken(ctx, secretManager, refreshToken, expiry)
		})

		// Set up client credentials persister for DCR (Dynamic Client Registration)
		authHandler.SetClientCredentialsPersister(func(
			clientID, clientSecret string,
			secretExpiry time.Time,
			regAccessToken, regClientURI string,
			tokenEndpointAuthMethod string,
			registeredCallbackPort int,
		) error {
			return r.persistClientCredentials(
				ctx, secretManager, clientID, clientSecret,
				secretExpiry, regAccessToken, regClientURI, tokenEndpointAuthMethod, registeredCallbackPort)
		})
	}

	// Perform authentication
	tokenSource, err := authHandler.Authenticate(ctx, r.Config.RemoteURL)
	if err != nil {
		return nil, fmt.Errorf("remote authentication failed: %w", err)
	}

	return tokenSource, nil
}

// decodeStoredRunConfig decodes stored state without ReadJSON: its migrations
// save state themselves and its normalizations are meant to stay in memory.
func decodeStoredRunConfig(reader io.Reader) (*RunConfig, error) {
	var stored *RunConfig
	if err := json.NewDecoder(reader).Decode(&stored); err != nil {
		// Custom unmarshalers (remote.Config, time.Time) can echo input.
		return nil, fmt.Errorf("invalid stored run configuration: %T", err)
	}
	if stored == nil {
		return nil, errors.New("stored run configuration is empty")
	}
	return stored, nil
}

// loadAndScrubRunConfig returns the stored state with legacy resolved secret
// values removed. It changes neither the live config nor the state on disk.
func (r *Runner) loadAndScrubRunConfig(ctx context.Context) (*RunConfig, error) {
	stored, err := state.LoadRunConfig(ctx, r.Config.BaseName, decodeStoredRunConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to load stored run configuration for %q: %w", r.Config.BaseName, err)
	}
	for i, reference := range stored.Secrets {
		parameter, err := secrets.ParseSecretParameter(reference)
		if err != nil {
			return nil, fmt.Errorf("invalid stored secret reference at index %d", i)
		}
		delete(stored.EnvVars, parameter.Target)
	}
	if stored.HeaderForward != nil {
		if err := scrubStoredHeaderParameters(stored.MiddlewareConfigs, stored.HeaderForward.AddHeadersFromSecret); err != nil {
			return nil, err
		}
	}
	return stored, nil
}

// scrubStoredHeaderParameters removes secret headers from header-forward
// entries, modifying the middlewares slice in place; pass a freshly decoded copy.
// Params are decoded into the struct the middleware factory uses, so duplicate
// or case-variant add_headers members resolve as they do at runtime.
func scrubStoredHeaderParameters(middlewares []types.MiddlewareConfig, secretHeaders map[string]string) error {
	secret := make(map[string]bool, len(secretHeaders))
	for name := range secretHeaders {
		secret[http.CanonicalHeaderKey(name)] = true
	}
	for i := range middlewares {
		if middlewares[i].Type != headerfwd.HeaderForwardMiddlewareName || len(middlewares[i].Parameters) == 0 {
			continue
		}
		var params headerfwd.HeaderForwardMiddlewareParams
		if err := json.Unmarshal(middlewares[i].Parameters, &params); err != nil {
			return fmt.Errorf("invalid stored header forwarding parameters: %T", err)
		}
		maps.DeleteFunc(params.AddHeaders, func(name, _ string) bool {
			return secret[http.CanonicalHeaderKey(name)]
		})
		encoded, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("failed to encode stored header forwarding parameters: %T", err)
		}
		middlewares[i].Parameters = encoded
	}
	return nil
}

func (r *Runner) persistRefreshToken(
	ctx context.Context,
	secretManager secrets.Provider,
	refreshToken string,
	expiry time.Time,
) error {
	updatedConfig, err := r.loadAndScrubRunConfig(ctx)
	if err != nil {
		return err
	}
	previousSecretName := ""
	if updatedConfig.RemoteAuthConfig != nil {
		previousSecretName = updatedConfig.RemoteAuthConfig.CachedRefreshTokenRef
	}
	secretName, err := authsecrets.GenerateUniqueSecretNameWithPrefix(
		r.Config.Name,
		"OAUTH_REFRESH_TOKEN_",
		secretManager,
	)
	if err != nil {
		return fmt.Errorf("failed to generate secret name: %w", err)
	}

	if err := authsecrets.StoreSecretInManagerWithProvider(ctx, secretName, refreshToken, secretManager); err != nil {
		return fmt.Errorf("failed to store refresh token: %w", err)
	}

	updatedRemoteAuthConfig := *r.Config.RemoteAuthConfig
	updatedConfig.RemoteAuthConfig = &updatedRemoteAuthConfig
	updatedRemoteAuthConfig.CachedRefreshTokenRef = secretName
	updatedRemoteAuthConfig.CachedTokenExpiry = expiry

	if err := updatedConfig.SaveState(ctx); err != nil {
		// The new secret is already stored but nothing references it, so it
		// would otherwise be orphaned just like the OAUTH_REFRESH_TOKEN_*
		// leaks this path is meant to prevent. Best-effort cleanup only: the
		// storage error is what we report, and the provider may be read-only.
		if secretName != previousSecretName {
			if deleteErr := secretManager.DeleteSecret(ctx, secretName); deleteErr != nil {
				slog.Warn("Failed to delete uncommitted OAuth refresh token secret",
					"secret_name", secretName, "error", deleteErr)
			}
		}
		return fmt.Errorf("failed to save config with token reference: %w", err)
	}

	// Preserve pointer identity so the auth handler and runner observe the same
	// complete config only after the durable write succeeds.
	*r.Config.RemoteAuthConfig = updatedRemoteAuthConfig

	// The new reference is durable. Remove the previous generation so restarts
	// do not leave orphaned OAUTH_REFRESH_TOKEN_* secrets behind (#3886). Only
	// delete a name this workload actually created: a config exported from
	// another workload can carry that workload's CachedRefreshTokenRef, and a
	// plain prefix check would let us delete its live secret. This is best
	// effort: the provider may be read-only, and the new token must not fail to
	// persist merely because stale cleanup failed.
	if previousSecretName != "" &&
		previousSecretName != secretName &&
		authsecrets.IsWorkloadOwnedSecretName(r.Config.Name, "OAUTH_REFRESH_TOKEN_", previousSecretName) {
		if err := secretManager.DeleteSecret(ctx, previousSecretName); err != nil {
			slog.Warn("Failed to delete previous OAuth refresh token secret",
				"secret_name", previousSecretName, "error", err)
		}
	}

	slog.Debug("Stored OAuth refresh token in secret manager", "secret_name", secretName)
	return nil
}

func (r *Runner) persistClientCredentials(
	ctx context.Context,
	secretManager secrets.Provider,
	clientID, clientSecret string,
	secretExpiry time.Time,
	regAccessToken, regClientURI string,
	tokenEndpointAuthMethod string,
	registeredCallbackPort int,
) error {
	updatedConfig, err := r.loadAndScrubRunConfig(ctx)
	if err != nil {
		return err
	}
	updatedRemoteAuthConfig := remote.Config{}
	if r.Config.RemoteAuthConfig != nil {
		updatedRemoteAuthConfig = *r.Config.RemoteAuthConfig
	}
	updatedConfig.RemoteAuthConfig = &updatedRemoteAuthConfig
	updatedRemoteAuthConfig.CachedClientID = clientID

	if clientSecret != "" {
		clientSecretSecretName := updatedRemoteAuthConfig.CachedClientSecretRef
		if clientSecretSecretName == "" {
			clientSecretSecretName, err = authsecrets.GenerateUniqueSecretNameWithPrefix(
				r.Config.Name,
				"OAUTH_CLIENT_SECRET_",
				secretManager,
			)
			if err != nil {
				return fmt.Errorf("failed to generate client secret secret name: %w", err)
			}
		}

		if err := authsecrets.StoreSecretInManagerWithProvider(ctx, clientSecretSecretName, clientSecret, secretManager); err != nil {
			return fmt.Errorf("failed to store client secret: %w", err)
		}
		updatedRemoteAuthConfig.CachedClientSecretRef = clientSecretSecretName
	}

	updatedRemoteAuthConfig.CachedSecretExpiry = secretExpiry

	if regAccessToken != "" {
		regTokenSecretName := updatedRemoteAuthConfig.CachedRegTokenRef
		if regTokenSecretName == "" {
			regTokenSecretName, err = authsecrets.GenerateUniqueSecretNameWithPrefix(r.Config.Name, "OAUTH_REG_TOKEN_", secretManager)
			if err != nil {
				return fmt.Errorf("failed to generate registration token secret name: %w", err)
			}
		}

		if err := authsecrets.StoreSecretInManagerWithProvider(ctx, regTokenSecretName, regAccessToken, secretManager); err != nil {
			return fmt.Errorf("failed to store registration access token: %w", err)
		}
		updatedRemoteAuthConfig.CachedRegTokenRef = regTokenSecretName
		slog.Debug("Stored DCR registration access token for RFC 7592 operations")
	}

	updatedRemoteAuthConfig.CachedRegClientURI = regClientURI
	updatedRemoteAuthConfig.CachedTokenEndpointAuthMethod = tokenEndpointAuthMethod
	updatedRemoteAuthConfig.CachedDCRCallbackPort = registeredCallbackPort

	if err := updatedConfig.SaveState(ctx); err != nil {
		return fmt.Errorf("failed to save config with client credentials: %w", err)
	}

	// Preserve pointer identity so the auth handler and runner continue to
	// observe the same complete config after the durable write succeeds.
	if r.Config.RemoteAuthConfig == nil {
		r.Config.RemoteAuthConfig = &updatedRemoteAuthConfig
	} else {
		*r.Config.RemoteAuthConfig = updatedRemoteAuthConfig
	}

	slog.Debug("Stored DCR client credentials", "client_id", clientID,
		"has_expiry", !secretExpiry.IsZero(),
		"has_reg_token", regAccessToken != "",
		"has_reg_uri", regClientURI != "")
	return nil
}

// Cleanup performs cleanup operations for the runner, including shutting down all middleware.
func (r *Runner) Cleanup(ctx context.Context) error {
	// For simplicity, return the last error we encounter during cleanup.
	lastErr := r.closeMiddlewares()

	// Close embedded auth server, then its auditor
	if r.embeddedAuthServer != nil {
		if err := r.embeddedAuthServer.Close(); err != nil {
			slog.Warn("Failed to close embedded auth server", "error", err)
			if lastErr == nil {
				lastErr = err
			}
		}
	}
	if err := r.authServerAuditor.Close(); err != nil {
		slog.Warn("Failed to close embedded auth server auditor", "error", err)
		if lastErr == nil {
			lastErr = err
		}
	}

	// Stop the diagnostics listener before the telemetry provider it scrapes
	// from is shut down.
	if err := r.stopDiagnosticsServer(ctx); err != nil {
		slog.Warn("Failed to stop diagnostics server", "error", err)
		if lastErr == nil {
			lastErr = err
		}
	}

	// Legacy telemetry provider cleanup (will be removed when telemetry middleware handles it)
	if r.telemetryProvider != nil {
		slog.Debug("Shutting down telemetry provider")
		if err := r.telemetryProvider.Shutdown(ctx); err != nil {
			slog.Warn("failed to shutdown telemetry provider", "error", err)
			lastErr = err
		}
	}

	// Stop background authentication monitoring for remote workloads
	// Cancel the monitoring context to stop the background goroutine
	if r.monitoringCancel != nil {
		r.monitoringCancel()
		r.monitoringCancel = nil
	}

	return lastErr
}

// closeMiddlewares closes every middleware instance and forgets them, so a
// second call closes nothing. It logs each failure and returns the last one.
func (r *Runner) closeMiddlewares() error {
	var lastErr error
	for i, middleware := range r.middlewares {
		if err := middleware.Close(); err != nil {
			slog.Warn("Failed to close middleware", "index", i, "error", err)
			lastErr = err
		}
	}
	r.middlewares = nil
	return lastErr
}

// isReadyStatus reports whether an HTTP status code from the readiness probe indicates
// the MCP server is ready. A 200 always means ready. When authExpected is true, a 401 or
// 403 also means ready: it proves the local proxy listener is up and its auth middleware
// is enforcing credentials against the unauthenticated probe.
//
// Today ToolHive's OIDC validator rejects the tokenless probe with 401; 403 is accepted
// defensively to cover upstream IdP or edge behavior, not any current ToolHive code path.
func isReadyStatus(statusCode int, authExpected bool) bool {
	if statusCode == http.StatusOK {
		return true
	}
	return authExpected && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden)
}

// waitForInitializeSuccess repeatedly checks if the MCP server is ready to accept requests.
// This prevents timing issues where clients try to connect before the server is fully ready.
// It makes repeated attempts with exponential backoff up to a maximum timeout.
//
// The probe is unauthenticated and targets ToolHive's own local proxy. When authExpected
// is true (the workload has OIDC configured), an HTTP 401 or 403 is treated as "ready":
// it proves the proxy listener is up and the auth middleware is enforcing credentials. When
// authExpected is false, only HTTP 200 is accepted.
//
// Note that in the OIDC case readiness reflects only the proxy/auth layer being up — the
// auth middleware rejects the probe before the request reaches the backend, so this probe
// does not confirm backend MCP server initialization.
//
// Note: This function should not be called for STDIO transport.
func waitForInitializeSuccess(
	ctx context.Context,
	serverURL, transportType string,
	authExpected bool,
	maxWaitTime time.Duration,
) error {
	// Determine the endpoint and method to use based on transport type
	var endpoint string
	var method string
	var payload string

	switch transportType {
	case "streamable-http", "streamable":
		// For streamable-http, send initialize request to /mcp endpoint
		// Format: http://localhost:port/mcp
		endpoint = serverURL
		method = "POST"
		payload = fmt.Sprintf(
			`{"jsonrpc":"2.0","method":"initialize","id":"toolhive-init-check",`+
				`"params":{"protocolVersion":%q,"capabilities":{},`+
				`"clientInfo":{"name":"toolhive","version":"1.0"}}}`,
			probeProtocolVersion,
		)
	case "sse":
		// For SSE, just check if the SSE endpoint is available
		// We can't easily call initialize without establishing a full SSE connection,
		// so we just verify the endpoint responds.
		// Format: http://localhost:port/sse#container-name -> http://localhost:port/sse
		endpoint = serverURL
		// Remove fragment if present (everything after #)
		if idx := strings.Index(endpoint, "#"); idx != -1 {
			endpoint = endpoint[:idx]
		}
		method = "GET"
		payload = ""
	default:
		// For other transports, no HTTP check is needed
		slog.Debug("Skipping readiness check for transport type", "transport", transportType)
		return nil
	}

	// Setup retry logic with exponential backoff
	startTime := time.Now()
	attempt := 0
	delay := 100 * time.Millisecond
	maxDelay := 2 * time.Second // Cap at 2 seconds between retries

	// Per-attempt outcomes below log at DEBUG, which is invisible in a default
	// deployment — a workload stuck in `starting` for minutes then shows no
	// trace of WHY the probe kept failing. Surface a periodic INFO progress
	// line (long-running operation) carrying the last observed outcome.
	// Every loop iteration assigns lastObserved before it is read.
	var lastObserved string
	const progressInterval = 30 * time.Second
	nextProgressLog := progressInterval

	slog.Info("Waiting for MCP server to be ready", "endpoint", endpoint, "timeout", maxWaitTime)

	// Create HTTP client with a reasonable timeout for requests.
	// Restrict redirects to the same host so a 3xx returned by a transparent
	// proxy (which does not follow cross-host redirects itself) cannot steer
	// the readiness probe onto another host.
	httpClient := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: networking.SameHostRedirectPolicy(),
	}

	for {
		attempt++

		// Make the readiness check request
		var req *http.Request
		var err error
		if payload != "" {
			req, err = http.NewRequestWithContext(ctx, method, endpoint, bytes.NewBufferString(payload))
		} else {
			req, err = http.NewRequestWithContext(ctx, method, endpoint, nil)
		}

		if err != nil {
			slog.Debug("Failed to create request", "attempt", attempt, "error", err)
			lastObserved = fmt.Sprintf("failed to create request: %v", err)
		} else {
			if method == "POST" {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				// No MCP-Protocol-Version header: it is scoped to post-initialize
				// requests (carrying the negotiated version) and a server MUST reject
				// an unsupported value with HTTP 400. The initialize body's
				// protocolVersion negotiates gracefully instead. See probeProtocolVersion.
			}

			resp, err := httpClient.Do(req) // #nosec G704 -- endpoint is the local MCP server readiness URL
			if err == nil {
				statusCode := resp.StatusCode
				if isReadyStatus(statusCode, authExpected) {
					//nolint:errcheck // Ignoring close error on response body
					_ = resp.Body.Close()
					elapsed := time.Since(startTime)
					slog.Debug("MCP server is ready", //nolint:gosec // G706: status code and attempt are integers
						"elapsed", elapsed, "attempt", attempt, "status_code", statusCode)
					return nil
				}

				// Drain and close the response body before the next retry so the
				// underlying connection can be reused instead of leaking until return.
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				//nolint:errcheck // Ignoring close error on response body in retry path
				_ = resp.Body.Close()

				slog.Debug("Server returned status", //nolint:gosec // G706: status code and attempt are integers
					"status_code", statusCode, "attempt", attempt)
				lastObserved = fmt.Sprintf("HTTP %d", statusCode)
			} else {
				slog.Debug("Failed to reach endpoint", "attempt", attempt, "error", err)
				lastObserved = fmt.Sprintf("unreachable: %v", err)
			}
		}

		// Check if we've exceeded the maximum wait time
		elapsed := time.Since(startTime)
		if elapsed >= maxWaitTime {
			return fmt.Errorf("initialize not successful after %v (%d attempts, last observed: %s)",
				elapsed, attempt, lastObserved)
		}

		if elapsed >= nextProgressLog {
			slog.Info("Still waiting for MCP server to be ready", //nolint:gosec // G706: attempt is an integer
				"endpoint", endpoint, "elapsed", elapsed.Round(time.Second), "attempt", attempt, "last_observed", lastObserved)
			nextProgressLog += progressInterval
		}

		// Wait before retrying
		select {
		case <-ctx.Done():
			return fmt.Errorf("context cancelled while waiting for initialize")
		case <-time.After(delay):
			// Continue to next attempt
		}

		// Update delay for next iteration with exponential backoff
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}

// startEmbeddedAuthServerListener starts the embedded auth server's TLS
// listener when one is configured, and is a no-op otherwise. The listener port
// is fixed and part of the issuer URL, so a clash with the proxy or diagnostics
// port is reported instead of being resolved by picking another port.
func (r *Runner) startEmbeddedAuthServerListener() error {
	if r.embeddedAuthServer == nil || r.Config.EmbeddedAuthServerConfig == nil ||
		r.Config.EmbeddedAuthServerConfig.TLSListener == nil {
		return nil
	}
	if r.Config.Port == authserverrunner.TLSListenerPort {
		return fmt.Errorf("proxy port %d conflicts with the auth server TLS listener port", r.Config.Port)
	}
	if r.prometheusHandler != nil && diagnosticsPort(r.Config.TelemetryConfig) == authserverrunner.TLSListenerPort {
		return fmt.Errorf("diagnostics port %d conflicts with the auth server TLS listener port", authserverrunner.TLSListenerPort)
	}
	if err := r.embeddedAuthServer.Start(); err != nil {
		return fmt.Errorf("failed to start auth server TLS listener: %w", err)
	}
	return nil
}

// keepStatusOnStartup reports whether the startup write of running must keep the
// current status, because a transport callback set it while the workload started.
// A status that cannot be read, because the workload is not found or the read
// fails, is not kept: startup writes running regardless.
func keepStatusOnStartup(current rt.WorkloadStatus, _ error) bool {
	return current == rt.WorkloadStatusUnauthenticated || current == rt.WorkloadStatusUnhealthy
}

// keepStatusOnRemoteUnhealthy reports whether a failed health check must keep the
// current status rather than write unhealthy. It keeps:
//   - unhealthy, so the repeated callback does not rewrite it;
//   - unauthenticated, which the health check cannot clear, so letting it through
//     would let a later recovery report a server that rejects every request as running;
//   - stopping, stopped and removing, which the workload manager writes while it
//     shuts the proxy down, during which a health check can still fail;
//   - a status that cannot be read: a workload that is not found has been deleted,
//     and writing would recreate its status, and a failed read is retried on the
//     next failed check.
func keepStatusOnRemoteUnhealthy(current rt.WorkloadStatus, readErr error) bool {
	return readErr != nil ||
		current == rt.WorkloadStatusUnhealthy ||
		current == rt.WorkloadStatusUnauthenticated ||
		current == rt.WorkloadStatusStopping ||
		current == rt.WorkloadStatusStopped ||
		current == rt.WorkloadStatusRemoving
}

// keepStatusOnRemoteRecovered reports whether a passing health check must keep the
// current status rather than write running. It writes only over unhealthy, so it
// never overrides a status another writer set in the meantime, nor one it cannot read.
func keepStatusOnRemoteRecovered(current rt.WorkloadStatus, readErr error) bool {
	return readErr != nil || current != rt.WorkloadStatusUnhealthy
}

// remoteUnhealthyStatusContext is the status context of a remote workload that
// failed its health checks.
const remoteUnhealthyStatusContext = "Remote server failed health checks"

// markRemoteUnhealthy is the health check failure callback for remote servers. It
// writes unhealthy unless keepStatusOnRemoteUnhealthy keeps the current status. It
// does not report failures to the proxy: the proxy calls it again on every failed
// check while the server stays unhealthy, so a failed read or write is retried.
func (r *Runner) markRemoteUnhealthy() {
	// Use Background context for status update callback - this is triggered by health check
	// failure and is independent of any request context. The callback is fired asynchronously
	// and needs its own lifecycle separate from the transport's parent context.
	changed, err := r.transitionWorkloadStatus(
		context.Background(),
		keepStatusOnRemoteUnhealthy,
		rt.WorkloadStatusUnhealthy,
		remoteUnhealthyStatusContext,
	)
	if err != nil {
		slog.Warn("failed to mark remote server unhealthy, retrying on the next failed health check",
			"server", r.Config.BaseName, "error", err)
		return
	}
	if changed {
		slog.Warn("health check failed for remote server, marking as unhealthy", "server", r.Config.BaseName)
	}
}

// markRemoteRecovered is the health check recovery callback for remote servers. It
// moves the workload back to running only from unhealthy. It returns nil when the
// recovery is handled: the status was written, or was deliberately left alone
// because it is not unhealthy or the workload is not found. It returns an error
// when the status cannot be read or written, so the proxy calls it again on the
// next passing check rather than losing the recovery.
func (r *Runner) markRemoteRecovered() error {
	_, err := r.transitionWorkloadStatus(
		context.Background(),
		keepStatusOnRemoteRecovered,
		rt.WorkloadStatusRunning,
		"",
	)
	return err
}

// transitionWorkloadStatus sets the workload status, unless preserve is non-nil
// and reports that the current status must be kept, and reports whether it wrote.
// It holds statusMu so the read and the write are atomic with respect to the
// other callers.
//
// preserve receives the current status and the error from reading it. When the
// read fails, current is unknown and readErr is non-nil; rt.ErrWorkloadNotFound
// means the workload has no status. If preserve keeps a status whose read failed
// with any other error, transitionWorkloadStatus returns that error, so the caller
// can retry; a workload that is not found is not an error. If preserve lets the
// write through despite a failed read, the write proceeds.
func (r *Runner) transitionWorkloadStatus(
	ctx context.Context,
	preserve func(current rt.WorkloadStatus, readErr error) bool,
	status rt.WorkloadStatus,
	statusContext string,
) (bool, error) {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()

	if preserve != nil {
		workload, readErr := r.statusManager.GetWorkload(ctx, r.Config.BaseName)
		current := rt.WorkloadStatusUnknown
		if readErr == nil {
			current = workload.Status
		}
		readFailed := readErr != nil && !errors.Is(readErr, rt.ErrWorkloadNotFound)
		if preserve(current, readErr) {
			if readFailed {
				return false, fmt.Errorf("failed to get current workload status: %w", readErr)
			}
			slog.Debug("preserving workload status",
				"workload", r.Config.BaseName, "status", current, "skipped_status", status)
			return false, nil
		}
		if readFailed {
			slog.Warn("failed to get current workload status, setting it anyway",
				"workload", r.Config.BaseName, "status", status, "error", readErr)
		}
	}

	if err := r.statusManager.SetWorkloadStatus(ctx, r.Config.BaseName, status, statusContext); err != nil {
		return false, err
	}
	return true, nil
}
