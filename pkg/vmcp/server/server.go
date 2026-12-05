// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package server implements the Virtual MCP Server that aggregates
// multiple backend MCP servers into a unified interface.
//
// The server exposes aggregated capabilities (tools, resources, prompts)
// and routes incoming MCP protocol requests to appropriate backend workloads.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	asrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/bodylimit"
	"github.com/stacklok/toolhive/pkg/diagnostics"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	baseratelimit "github.com/stacklok/toolhive/pkg/ratelimit"
	"github.com/stacklok/toolhive/pkg/recovery"
	"github.com/stacklok/toolhive/pkg/telemetry"
	transportmiddleware "github.com/stacklok/toolhive/pkg/transport/middleware"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/codemode"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
	"github.com/stacklok/toolhive/pkg/vmcp/headerforward"
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	vmcpratelimit "github.com/stacklok/toolhive/pkg/vmcp/ratelimit"
	"github.com/stacklok/toolhive/pkg/vmcp/router"
	"github.com/stacklok/toolhive/pkg/vmcp/server/sessionmanager"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
	vmcpstatus "github.com/stacklok/toolhive/pkg/vmcp/status"
)

const (
	// defaultReadHeaderTimeout prevents slowloris attacks by limiting time to read request headers.
	defaultReadHeaderTimeout = 10 * time.Second

	// defaultReadTimeout is the maximum duration for reading the entire request, including body.
	defaultReadTimeout = 30 * time.Second

	// defaultWriteTimeout is the server-level write deadline set on http.Server.WriteTimeout.
	// It protects all routes (health, metrics, well-known, etc.) from slow-write clients.
	// For MCP POST requests, transportmiddleware.WriteTimeout clears this during
	// handler computation and re-arms it when a non-streaming response starts.
	// Qualifying SSE connections remain unbounded (golang/go#16100).
	defaultWriteTimeout = 30 * time.Second

	// defaultIdleTimeout is the maximum amount of time to wait for the next request when keep-alive's are enabled.
	defaultIdleTimeout = 120 * time.Second

	// defaultMaxHeaderBytes is the maximum size of request headers in bytes (1 MB).
	defaultMaxHeaderBytes = 1 << 20

	// defaultShutdownTimeout bounds HTTP draining, not the subsequent resource cleanup.
	defaultShutdownTimeout = 10 * time.Second

	// defaultHeartbeatInterval sends SSE heartbeat pings on GET connections.
	// Prevents proxies/load balancers from closing idle SSE connections.
	defaultHeartbeatInterval = 30 * time.Second

	// defaultSessionTTL is the default session time-to-live duration.
	// Sessions that are inactive for this duration will be automatically cleaned up.
	defaultSessionTTL = 30 * time.Minute

	// Transport defaults shared by New and Serve (buildServeConfig) so the two
	// entry points cannot drift while New is not yet routed through Serve.
	defaultServerName    = "toolhive-vmcp"
	defaultServerVersion = "0.1.0"
	defaultHost          = "127.0.0.1"
	defaultEndpointPath  = "/mcp"

	// defaultCapabilityCacheTTL bounds how long the per-identity aggregated capability view is
	// reused before re-sweeping backends. The core re-aggregates on every call (it holds no
	// per-session cache), so without this the Serve path does a full backend tools/list sweep
	// per tool call; a short TTL collapses bursts of calls into ~one sweep while keeping
	// staleness tighter than the legacy once-per-session refresh.
	defaultCapabilityCacheTTL = 30 * time.Second
)

// cacheTTL returns the capability cache TTL: the default unless a test overrode it.
func (c *Config) cacheTTL() time.Duration {
	if c.capabilityCacheTTL != 0 {
		return c.capabilityCacheTTL
	}
	return defaultCapabilityCacheTTL
}

// heartbeatInterval returns the configured heartbeat interval, or the default
// when the configured value is zero or negative (unset or invalid).
func heartbeatInterval(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultHeartbeatInterval
	}
	return d
}

//go:generate mockgen -destination=mocks/mock_watcher.go -package=mocks -source=server.go Watcher

// Watcher is the interface for Kubernetes backend watcher integration.
// Used in dynamic mode (outgoingAuth.source: discovered) to gate readiness
// on controller-runtime cache sync before serving requests.
type Watcher interface {
	// WaitForCacheSync waits for the Kubernetes informer caches to sync.
	// Returns true if caches synced successfully, false on timeout or error.
	WaitForCacheSync(ctx context.Context) bool
}

// Config holds the Virtual MCP Server configuration.
type Config struct {
	// capabilityCacheTTL overrides defaultCapabilityCacheTTL when non-zero; a negative value
	// disables the cache. Only export_test.go sets it.
	capabilityCacheTTL time.Duration

	// ScopeAuthorization is passed to the core and used for discovery metadata.
	ScopeAuthorization *vmcp.ScopeAuthorizationConfig
	// ScopeChallenge configures refusal encoding; New wires policy and transport together.
	ScopeChallenge *ScopeChallengeConfig

	// Name is the server name exposed in MCP protocol
	Name string

	// Version is the server version
	Version string

	// GroupRef is the name of the MCPGroup containing backend workloads.
	// Used for operational visibility in status endpoint and logging.
	GroupRef string

	// Host is the bind address (default: "127.0.0.1")
	Host string

	// Port is the bind port (default: 4483)
	Port int

	// EndpointPath is the MCP endpoint path (default: "/mcp")
	EndpointPath string

	// SessionTTL is the session time-to-live duration (default: 30 minutes)
	// Sessions inactive for this duration will be automatically cleaned up
	SessionTTL time.Duration

	// HeartbeatInterval configures the SSE keep-alive ping interval on GET
	// connections. When zero, the Handler defaults to defaultHeartbeatInterval (30s).
	// Prevents proxies/load balancers from closing idle SSE connections.
	//
	// This is intentionally plumbed end-to-end (ServerConfig → Config → Handler →
	// WithHeartbeatInterval) ahead of any CLI-flag or CRD wiring. No external entry
	// point sets it yet, so in practice it is always the default unless an embedder
	// assigns it programmatically; the plumbing exists so surfacing a flag/field
	// later is a one-line change rather than a re-thread through the server.
	HeartbeatInterval time.Duration

	// AuthMiddleware is the optional authentication middleware to apply to MCP routes.
	// If nil, no authentication is required.
	// This should be a composed middleware chain (e.g., TokenValidator + MCP parser).
	AuthMiddleware func(http.Handler) http.Handler

	// AuthzMiddleware is the optional authorization middleware to apply AFTER discovery.
	// Split from AuthMiddleware so authz can access discovered tool annotations
	// injected by the annotation enrichment middleware.
	// If nil, no authorization is performed.
	AuthzMiddleware func(http.Handler) http.Handler

	// AuthInfoHandler is the optional handler for /.well-known/oauth-protected-resource endpoint.
	// Exposes OIDC discovery information about the protected resource.
	AuthInfoHandler http.Handler

	// PassthroughHeaders is an allowlist of incoming client header names that the
	// vMCP forwards, unchanged, to every backend it calls. They are captured
	// per-request at the incoming edge (headerforward.CaptureMiddleware) and merged
	// into the header-forward config of each backend call the request triggers.
	// Empty disables capture (no middleware is installed).
	PassthroughHeaders []string

	// Instructions sets the instructions of the initialize and server/discover
	// results the MCP endpoint returns (see mcp.NewInstructionsMiddleware). If
	// nil, they are returned as the SDK and the core produce them.
	Instructions *instructions.Config

	// RateLimiter is the optional core-layer limiter applied at CallTool.
	// It runs below the session optimizer, so tool names are already resolved
	// to the backend tool name before bucket selection.
	RateLimiter baseratelimit.Limiter

	// AuthServer is the optional embedded authorization server.
	// When non-nil, the routes returned by Routes() are registered on the mux
	// alongside the protected resource metadata endpoint.
	AuthServer *asrunner.EmbeddedAuthServer

	// ConnectAnswerer converts the "requires upstream authorization" error of a
	// tools/call into a URL elicitation answer. It is an embedder option with no
	// YAML or CRD field. Nil keeps the plain isError result unless AuthServer is
	// set: then New installs a default that answers with the embedded auth
	// server's fixed connect link, for tokens that server issued. An embedder
	// that builds the core with core.New and serves it with Serve gets no
	// default. To keep the plain isError when AuthServer is set, set a
	// ConnectAnswerer that returns nil, nil.
	ConnectAnswerer vmcp.ConnectAnswerer

	// TelemetryProvider is the optional telemetry provider.
	// If nil, no telemetry is recorded.
	TelemetryProvider *telemetry.Provider

	// UsageMetricsMiddleware is the optional anonymous usage metrics middleware.
	// It is applied inside the MCP parsing middleware, which it depends on. If
	// nil, no usage is reported. ToolHive's own entry points set it
	// (pkg/vmcp/cli); embedders should leave it nil (see docs/arch/vmcp-library.md).
	UsageMetricsMiddleware func(http.Handler) http.Handler

	// AuditConfig is the optional audit configuration.
	// If nil, no audit logging is performed.
	// Component should be set to "vmcp-server" to distinguish vMCP audit logs.
	AuditConfig *audit.Config

	// AuditSubjectEnricher optionally adds embedder-supplied subjects to every
	// audit event, both the per-request MCP events and the composite-tool
	// workflow events. It is set from Go only and has no effect when
	// AuditConfig is nil. See audit.SubjectEnricher.
	AuditSubjectEnricher audit.SubjectEnricher

	// HealthMonitorConfig is the optional health monitoring configuration.
	// If nil, health monitoring is disabled.
	HealthMonitorConfig *health.MonitorConfig

	// StatusReportingInterval is the interval for reporting status updates.
	// If zero, defaults to 30 seconds.
	// Lower values provide faster status updates but increase API server load.
	StatusReportingInterval time.Duration

	// Watcher is the optional Kubernetes backend watcher for dynamic mode.
	// Only set when running in K8s with outgoingAuth.source: discovered.
	// Used for /readyz endpoint to gate readiness on cache sync.
	Watcher Watcher

	// OptimizerFactory builds an optimizer from a list of tools.
	// If not set, the optimizer is disabled.
	OptimizerFactory func(context.Context, []server.ServerTool) (optimizer.Optimizer, error)

	// OptimizerConfig holds the parsed optimizer search parameters (typed values).
	// When non-nil, Start() creates the search store, wires the OptimizerFactory,
	// and registers the store cleanup in shutdownFuncs.
	// A nil value disables the optimizer.
	OptimizerConfig *optimizer.Config

	// CodeModeConfig enables vMCP code mode. When non-nil, New wraps the core with a
	// codemode decorator that advertises the execute_tool_script virtual tool and runs
	// submitted Starlark scripts, whose inner tool calls route back through core.CallTool
	// (so the core admission seam authorizes each one). The decorator sits below any
	// optimizer: execute_tool_script appears in the core's tool set, so an enabled
	// optimizer indexes and routes to it like any other tool. A nil value (the default)
	// leaves the core undecorated and execute_tool_script absent from tools/list.
	//
	// Unlike the optimizer (which is mutually exclusive with Authz, see the guard in New),
	// code mode may be combined with Authz: a script's inner tool calls are re-authorized
	// by real name through the core admission seam, so Cedar remains the gate on everything
	// a script can do. See the codemode.decorator doc for the full rationale.
	//
	// When TelemetryProvider is set, New attaches code mode OTel metrics and
	// spans on a copy: the value passed in is not changed.
	CodeModeConfig *codemode.Config

	// StatusReporter enables vMCP runtime to report operational status.
	// In Kubernetes mode: Updates VirtualMCPServer.Status (requires RBAC)
	// In CLI mode: NoOpReporter (no persistent status)
	// If nil, status reporting is disabled.
	StatusReporter vmcpstatus.Reporter

	// SessionFactory creates MultiSessions for session management.
	// Required; must not be nil.
	SessionFactory vmcpsession.MultiSessionFactory

	// SessionStorage configures the session storage backend.
	// When nil or provider is "memory", local in-process storage is used.
	// When provider is "redis", a Redis-backed store is created for cross-pod
	// session persistence; the Redis password is read from the
	// THV_SESSION_REDIS_PASSWORD environment variable.
	SessionStorage *vmcpconfig.SessionStorageConfig

	// Aggregator merges backend capabilities into the advertised set. It is consumed
	// by the domain core (core.Config.Aggregator) that New builds via deriveCoreConfig:
	// the core is the single aggregator on the New/Serve path, so the session factory
	// must NOT also aggregate. Required; New fails (via core.New) when nil. The
	// composition root supplies it (the same aggregator that backs discovery).
	Aggregator aggregator.Aggregator

	// Authz is the authorizer-agnostic authorization config fed to the core admission
	// seam (core.Config.Authz). A nil value means authorization is unconfigured
	// (allow-all), matching the legacy `AuthzMiddleware != nil` guard: the composition
	// root populates it only when Cedar policies exist. It is distinct from the
	// (vestigial) AuthzMiddleware field — the core enforces authz from this config, not
	// from the HTTP middleware. When non-nil, Name must be non-empty (the Cedar resource
	// entity name).
	Authz *authz.Config

	// CallBinding is the enforcement of access tokens bound to one MCP call.
	// The vMCP always enforces a token that carries an authorization_details
	// entry of type https://toolhive.dev/mcp_tool_call: with a tool-call entry
	// it may start only the one tools/call the entry names, once; with a
	// list-call entry, only the one list call the entry names, answered with
	// only that backend's items. The Binding, built by callbinding.New from a
	// callbinding.Config, adds the clients whose tokens must carry one, the
	// maximum call duration, the single-use record, and the parameters of the
	// 401 challenge. Give the same Binding to the incoming auth factory
	// (factory.WithCallBinding), so the token validator accepts the messages
	// of a call that outlives its token. Nil is the zero Config's Binding: no
	// client listed, the record in memory, on this replica only.
	CallBinding *callbinding.Binding
}

// Server is the Virtual MCP Server that aggregates multiple backends.
type Server struct {
	config *Config

	// core is the domain VMCP and the single source of truth for the advertised
	// capability set and call routing: session registration sources
	// tools/resources from core.ListTools/ListResources, request handlers
	// delegate to core.CallTool/ReadResource, and authorization is enforced by
	// the core admission seam. Serve always sets it, so it is non-nil for every
	// server (BackendHealth keeps a defensive nil guard regardless).
	core core.VMCP

	// authzGateEnabled installs the pre-dispatch authorization CallGate in Handler.
	// Authz is core-owned and stripped from the transport ServerConfig (see
	// deriveServerConfig / buildServeConfig), so it never reaches s.config; New —
	// the only composition path that knows the authz config — sets this flag from
	// cfg.Authz != nil after Serve builds the Server. It stays false for direct-Serve
	// callers, which have no way to configure authorization and run allow-all cores.
	authzGateEnabled bool

	// callBinding enforces call-bound access tokens (call_binding.go). Serve
	// always sets it.
	callBinding *callBinding

	// openRequests tracks the Legacy requests running on each session, so the
	// owner's DELETE can cancel them (open_requests.go).
	openRequests openRequests

	// optimizerFactory builds a per-session optimizer over the core's advertised
	// tools. Set only when the optimizer is enabled (nil otherwise). When non-nil,
	// session registration advertises find_tool/
	// call_tool in place of the raw core tools and dispatches call_tool's inner
	// invocation through core.CallTool. The shared store and cleanup are owned by the
	// session manager; this is the resolved factory surfaced via Manager.OptimizerFactory.
	optimizerFactory func(context.Context, []server.ServerTool) (optimizer.Optimizer, error)

	// MCP protocol server (stacklok/toolhive-core/mcpcompat)
	mcpServer *server.MCPServer

	// HTTP server for Streamable HTTP transport
	httpServer *http.Server

	// diagnosticsServer serves the Prometheus /metrics endpoint on its own
	// listener, keeping it off the port that serves MCP traffic. Nil unless the
	// telemetry provider exposes a Prometheus handler.
	diagnosticsServer *diagnostics.Server

	// Network listener (tracks actual bound port when using port 0)
	listener   net.Listener
	listenerMu sync.RWMutex

	// Backend registry for capability discovery
	// For static mode (CLI), this is an immutable registry created from initial backends.
	// For dynamic mode (K8s), this is a DynamicRegistry updated by the operator.
	backendRegistry vmcp.BackendRegistry

	// Session manager for tracking MCP protocol sessions
	// This is ToolHive's session.Manager (pkg/transport/session) - the same component
	// used by streamable proxy for MCP session tracking. It handles:
	//   - Session storage and retrieval
	//   - TTL-based cleanup of inactive sessions
	//   - Session lifecycle management
	sessionManager *transportsession.Manager

	// sessionDataStorage is the pluggable key-value backend for session metadata.
	// Currently always LocalSessionDataStorage (in-memory, single-process).
	// Redis-backed storage for multi-pod deployments is not yet wired.
	sessionDataStorage transportsession.DataStorage

	// vmcpSessionMgr manages session-scoped backend client lifecycle.
	vmcpSessionMgr SessionManager

	// Ready channel signals when the server is ready to accept connections.
	// Closed once the listener is created and serving.
	ready     chan struct{}
	readyOnce sync.Once

	// statusReporter enables vMCP to report operational status to control plane.
	// Nil if status reporting is disabled.
	statusReporter vmcpstatus.Reporter

	// versionPollInterval overrides how often the registry version is polled.
	// Zero means the package default. Set per-Server so a test can shorten it
	// without mutating shared state a parallel test also reads.
	versionPollInterval time.Duration

	// shutdownFuncs contains cleanup functions to run during Stop().
	// Populated during Start() initialization before blocking; no mutex needed
	// since Stop() is only called after Start()'s select returns.
	shutdownFuncs []func(context.Context) error

	// resyncBaseCtx is the server-lifetime parent context for asynchronous
	// tools/resources/prompts list_changed resync work (#5748, #5969). It is
	// cancelled by a shutdownFunc on Stop, so an in-flight backend
	// re-aggregation triggered by a late notification cannot outlive the
	// server. Set by Serve; nil for direct-Serve callers that never register a
	// list_changed sink.
	resyncBaseCtx context.Context

	// healthResync tracks each live session's tools resync worker so a backend
	// health change can fan out to every session (#5786). The zero value is
	// usable; see serve_health_resync.go for registration/pruning lifecycle.
	healthResync healthResyncRegistry

	// sessionToolBackends records, per session, the backend ID that owns each
	// advertised tool name. A partial tools resync uses it to reconcile per
	// backend: it keeps the previous tools owned by failed backends and replaces
	// the tools owned by backends that answered, so removals propagate for
	// healthy backends even while another backend keeps failing (#6829). Populated
	// on registration and every tools resync; the entry is removed by
	// forgetSessionState on every session-end path (HTTP DELETE, TTL/sweep,
	// registration failure, binding-failure termination, and a resync that
	// finds the session gone). Guarded by sessionToolBackendsMu.
	sessionToolBackendsMu sync.Mutex
	sessionToolBackends   map[string]map[string]string
}

// buildSessionDataStorage constructs the DataStorage backend from cfg.
// When cfg.SessionStorage is nil or provider is "memory" (or empty), local in-process
// storage is used. When provider is "redis", a Redis-backed store is created
// using the address, DB, TLS settings, and key prefix from cfg.SessionStorage; the password
// is read from the THV_SESSION_REDIS_PASSWORD environment variable. A connection
// without verified TLS is tolerated but logged at WARN by the store constructor.
// Any other provider value is a misconfiguration and returns an error.
//
// Presence of THV_SESSION_REDIS_PASSWORD, not just its value, carries intent:
// the operator injects it only when sessionStorage.passwordRef (or a global
// default secret) is set. So an unset variable is an intended no-auth connection
// (tolerated, with one startup WARN naming the store), whereas a variable that is
// set but resolves to empty is a misconfiguration — a mis-keyed or emptied secret
// — and is rejected rather than silently downgraded, mirroring the embedded auth
// server's convertRedisACLConfig. An authenticated connection logs at INFO.
func buildSessionDataStorage(ctx context.Context, cfg *Config) (transportsession.DataStorage, error) {
	if cfg.SessionStorage != nil && cfg.SessionStorage.TLS != nil && cfg.SessionStorage.Provider != "redis" {
		return nil, fmt.Errorf("session storage TLS requires provider redis")
	}
	// Default to in-process storage when session storage is not configured,
	// or when the provider is explicitly "memory" or left empty.
	if cfg.SessionStorage == nil ||
		cfg.SessionStorage.Provider == "" ||
		strings.EqualFold(cfg.SessionStorage.Provider, "memory") {
		return transportsession.NewLocalSessionDataStorage(cfg.SessionTTL)
	}
	if cfg.SessionStorage.Provider != "redis" {
		return nil, fmt.Errorf("unsupported session storage provider %q (supported: \"memory\", \"redis\")",
			cfg.SessionStorage.Provider)
	}
	redisCfg, keyPrefix, err := sessionRedisConfig(cfg.SessionStorage)
	if err != nil {
		return nil, err
	}
	// Distinguish an authenticated connection (INFO) from a no-auth one (WARN):
	// an unset password is an intended no-auth connection, but the downgrade
	// should still be visible in logs rather than silent. The store holds session
	// data, so name it either way. Both records carry a "store" attribute matching
	// the embedded auth server's no-auth WARN (convertRedisRunConfig), so a single
	// log-based alert can match one key across both Redis consumers.
	// sessionRedisConfig rejects a set-but-empty password, so an empty one here
	// means the variable is unset.
	if redisCfg.Password == "" {
		slog.Warn("vMCP Redis session storage connecting without authentication "+
			"(THV_SESSION_REDIS_PASSWORD is not set)",
			"store", cfg.SessionStorage.Address,
			"address", cfg.SessionStorage.Address,
			"db", cfg.SessionStorage.DB,
			"key_prefix", keyPrefix,
		)
	} else {
		slog.Info("using Redis session storage",
			"store", cfg.SessionStorage.Address,
			"address", cfg.SessionStorage.Address,
			"db", cfg.SessionStorage.DB,
			"key_prefix", keyPrefix,
		)
	}
	return transportsession.NewRedisSessionDataStorage(ctx, redisCfg, keyPrefix, cfg.SessionTTL)
}

// sessionRedisConfig resolves the connection and key prefix of Redis session
// storage, which the optimizer's shared embeddings reuse (withSharedEmbeddings).
// The password comes from THV_SESSION_REDIS_PASSWORD.
func sessionRedisConfig(storage *vmcpconfig.SessionStorageConfig) (redisconn.Config, string, error) {
	keyPrefix := storage.KeyPrefix
	if keyPrefix == "" {
		keyPrefix = "thv:vmcp:session:"
	}
	password, passwordSet := os.LookupEnv(vmcpconfig.RedisPasswordEnvVar)
	// A set-but-empty password is a misconfiguration (the operator injected the
	// var from a passwordRef whose secret resolved empty), not a no-auth request.
	// Fail loudly rather than silently downgrading a store that holds session data.
	if passwordSet && password == "" {
		return redisconn.Config{}, "", fmt.Errorf(
			"%s is set but empty; unset it for a no-auth connection or fix the referenced secret",
			vmcpconfig.RedisPasswordEnvVar)
	}
	tlsCfg, err := storage.TLS.Load()
	if err != nil {
		return redisconn.Config{}, "", fmt.Errorf("redis session storage TLS configuration: %w", err)
	}
	return redisconn.Config{
		Addr:     storage.Address,
		Password: password,
		DB:       int(storage.DB),
		TLS:      tlsCfg,
	}, keyPrefix, nil
}

// New creates a Virtual MCP Server by composing the domain core (core.New) with the
// transport (Serve).
//
// It is the composition root for the in-memory Config form: it builds the backend
// health monitor (A2), assembles the core via core.New using the config projected by
// deriveCoreConfig, and hands that core to Serve with the transport config projected by
// deriveServerConfig. The transport/core wiring it once performed inline now lives
// behind core.New + Serve.
//
// The backendRegistry parameter provides the list of available backends:
// - For static mode (CLI), pass an immutable registry created from initial backends
// - For dynamic mode (K8s), pass a DynamicRegistry that will be updated by the operator
//
// Signature/contract changes for embedders (the body now routes through core.New + Serve):
//   - The discovery.Manager parameter was dropped when the discovery middleware was
//     removed; capability discovery is the core's responsibility. Existing callers must
//     drop that argument.
//   - Config.Aggregator is now REQUIRED (core.New rejects a nil aggregator); the core is
//     the single source of the advertised capability set.
//   - Config.AuthzMiddleware is vestigial: the Serve path never applies it. Authorization
//     is enforced by the core admission seam from Config.Authz. An embedder that enforced
//     Cedar authz only via AuthzMiddleware must set Config.Authz instead — New returns an
//     error (ErrInvalidConfig) if AuthzMiddleware is set without Authz, so a silent
//     allow-all fails fast at construction.
func New(
	ctx context.Context,
	cfg *Config,
	rt router.Router,
	backendClient vmcp.BackendClient,
	backendRegistry vmcp.BackendRegistry,
	workflowDefs map[string]*composer.WorkflowDefinition,
) (*Server, error) {
	// Resolve transport defaults for the transport side on a COPY (WithDefaults does not
	// mutate cfg). The core receives the RAW cfg so its ServerName is the un-defaulted
	// cfg.Name: Cedar authz keys on the real VirtualMCPServer name, not the synthetic
	// "toolhive-vmcp" transport fallback.
	resolved := WithDefaults(cfg)

	// AuthzMiddleware is vestigial on the New/Serve path (Serve never applies it; authz
	// moved to the core admission seam). Setting it without a corresponding Config.Authz
	// would silently degrade to allow-all — a security regression for an embedder that
	// relied on it for Cedar authz — so fail fast instead of logging a warning the embedder
	// is unlikely to notice. cli/serve.go sets Authz whenever it sets AuthzMiddleware, so
	// this never fires in-tree.
	if cfg.AuthzMiddleware != nil && cfg.Authz == nil {
		return nil, fmt.Errorf("%w: Config.AuthzMiddleware is set but has no effect on the "+
			"New/Serve path; set Config.Authz to enforce authorization, or clear AuthzMiddleware",
			vmcp.ErrInvalidConfig)
	}

	// The core admission seam has no representation for the optimizer's meta-tools
	// (find_tool/call_tool), so combining Authz with the optimizer would let those calls
	// bypass Cedar evaluation entirely. Fail fast per the admission seam contract (see the
	// core.Admission doc); the optimizer keeps its own HTTP-path authz until a focused PR.
	if cfg.Authz != nil && cfg.OptimizerConfig != nil {
		return nil, fmt.Errorf("%w: Config.Authz and Config.OptimizerConfig are mutually "+
			"exclusive; the optimizer meta-tools (find_tool, call_tool) are not represented "+
			"in the core admission seam", vmcp.ErrInvalidConfig)
	}

	// Cedar resource entities are scoped to MCP::"<Name>" (see Config.Authz), so an empty
	// Name with Authz set would key policies on MCP::"" and silently fail to match. core.New
	// also rejects this (its admission seam), but fail at the construction root too for a
	// clearer error consistent with the guards above.
	if cfg.Authz != nil && cfg.Name == "" {
		return nil, fmt.Errorf("%w: Config.Name is required when Config.Authz is set "+
			"(it is the Cedar resource entity name)", vmcp.ErrInvalidConfig)
	}

	// The SDK elicitation adapter wraps the mcp-go server Serve builds below, so it
	// cannot exist before core.New. Give the core a late-bound requester now and bind the
	// real adapter to Serve's server before serving begins (RequestElicitation is only
	// invoked at request time, after bind).
	elicitation := newLateBoundElicitationRequester()

	// Wrap the aggregator in a per-identity caching decorator: the core re-derives the
	// advertised view on every call, so without this the Serve path re-sweeps every backend's
	// tools/list per tool call. The cache is keyed on the session binding, platform user ID,
	// forwarded headers and backend IDs, so it does not serve one caller's view to a caller with
	// a different issuer, subject or delegated client. It does not key on the caller's tokens.
	cachedAgg := aggregator.NewCachingAggregator(cfg.Aggregator, cfg.cacheTTL())

	if err := cfg.validateScopeExecution(); err != nil {
		return nil, err
	}

	// Code mode telemetry is built before the core, so a failure here has
	// nothing to release.
	codeModeCfg, err := withCodeModeTelemetry(cfg.CodeModeConfig, cfg.TelemetryProvider)
	if err != nil {
		return nil, err
	}
	if err := registerCodeModeEnabledGauge(cfg.TelemetryProvider, cfg.Name, codeModeCfg != nil); err != nil {
		return nil, err
	}

	coreVMCP, err := core.New(deriveCoreConfig(
		cfg, cachedAgg, rt, backendClient, backendRegistry, workflowDefs,
		cfg.Authz, elicitation,
	))
	if err != nil {
		return nil, err
	}

	if cfg.RateLimiter != nil {
		coreVMCP = vmcpratelimit.NewDecorator(coreVMCP, cfg.RateLimiter)
	}

	// Wrap the core with the code mode decorator when enabled. It sits BELOW any optimizer:
	// ListTools now advertises execute_tool_script alongside the backend tools, so the
	// Serve-layer optimizer (if enabled) indexes it like any other tool, and the script's
	// inner calls route back through core.CallTool for admission. The decorator delegates
	// Close to the inner core, so New can release it if Serve fails and srv.Stop owns it on success.
	if codeModeCfg != nil {
		coreVMCP = codemode.NewDecorator(coreVMCP, codeModeCfg)
	}

	// On the New/Serve path the core is the single aggregator and the source of the
	// advertised set; the session factory only opens per-session backend connections and
	// binds identity. AdvertiseFromCore makes the session manager source tools from the
	// core and (when the optimizer is enabled) build the Serve-layer optimizer over the
	// core's tools instead of decorating the factory. Composite-tool workflows are owned
	// by the core, so no WorkflowDefs/ComposerFactory are wired here.
	sessMgrCfg := &sessionmanager.FactoryConfig{
		Base:              cfg.SessionFactory,
		OptimizerConfig:   cfg.OptimizerConfig,
		OptimizerFactory:  cfg.OptimizerFactory,
		TelemetryProvider: cfg.TelemetryProvider,
		AdvertiseFromCore: true,
		// Gate new-session backend connects on health status (#5861). Without this a
		// backend the monitor already knows is bad is still re-attempted by every new
		// session, and session creation blocks on it — so one bad backend sets the
		// floor for the whole tenant's initialize latency. BackendHealth() returns a
		// true nil interface when monitoring is disabled, which the session manager
		// reads as "attempt every backend" (the prior behaviour).
		//
		// A skipped backend's tools stay advertised and callable, but only because
		// AdvertiseFromCore is set just above: tools/call then routes through
		// core.CallTool over the core's aggregated view rather than the session's own
		// routing table, which is built solely from backends that connected. The
		// session does lose list_changed propagation for a skipped backend, partly
		// offset by InvalidateCapabilityCache being global (serve_list_changed.go) —
		// so any other backend's notification opportunistically sweeps in its changes.
		BackendHealth: coreVMCP.BackendHealth(),
	}

	// On success srv.Stop owns the core; on failure New must release it.
	srv, err := Serve(ctx, coreVMCP, deriveServerConfig(resolved, backendRegistry, sessMgrCfg))
	if err != nil {
		return nil, errors.Join(err, coreVMCP.Close())
	}

	// Enable the pre-dispatch authorization gate when Cedar policies are configured.
	// Authz is core-owned and not carried on the transport ServerConfig Serve builds
	// from, so New — which holds cfg.Authz — sets the flag here (see Server.authzGateEnabled).
	srv.authzGateEnabled = cfg.Authz != nil

	// Bind the elicitation adapter to the SDK server Serve built so composite-workflow
	// elicitation reaches the same mcp-go server that serves client traffic.
	elicitAdapter := NewSDKElicitationAdapter(srv.MCPServer())
	elicitation.bind(elicitAdapter)

	// Bind the server->client forwarders onto the concrete backend client so a
	// backend's mid-call elicitation, sampling, and progress/logging traffic is
	// relayed to the downstream client on the same session. This mirrors the
	// elicitation late-binding above (the SDK adapters wrap the mcp-go server Serve
	// just built, so they cannot exist before this point); a backend client that
	// does not implement the binder simply does not forward server->client traffic.
	if binder, ok := backendClient.(vmcp.ClientForwarderBinder); ok {
		binder.BindForwarders(
			elicitAdapter,
			NewSDKSamplingAdapter(srv.MCPServer()),
			NewSDKNotifierAdapter(srv.MCPServer()),
		)
	}

	return srv, nil
}

// Handler builds and returns the MCP HTTP handler without starting a listener.
// This enables embedding the vmcp server inside another HTTP server or framework.
// Embedders must stop accepting requests and fully drain their hosting HTTP server
// before calling Stop; Stop cannot drain an externally hosted handler.
// If the hosting server's drain is incomplete, retry it with a fresh context before Stop.
//
// The returned handler includes all routes (health, metrics, well-known, MCP)
// and the full HTTP middleware chain (see the chain comment in the body for
// the order, including session ownership). Rate limiting decorates the core VMCP
// and runs inside the MCP SDK handler.
//
// DNS-rebinding protection: on a loopback connection, the MCP route answers
// 403 when the Host header is not a loopback name, so a proxy or embedder that
// reaches it over loopback must send a loopback Host. The guard reads
// http.LocalAddrContextKey; when it is absent (the handler is not served by
// net/http) the request is passed through, so such embedders need their own Host
// check. See loopbackHostGuard for details.
//
// Each call builds a fresh handler. The method is safe to call multiple times.
// All returned handlers share the same underlying MCPServer and SessionManager,
// so callers should not serve concurrent traffic through multiple handlers.
func (s *Server) Handler(_ context.Context) (http.Handler, error) {
	// Create Streamable HTTP server with ToolHive session management. The
	// session-id manager is wrapped so an SDK-initiated termination (HTTP
	// DELETE) eagerly drops the session's health-resync worker (#5786) and
	// tool→backend map (#6829); see pruneOnTerminateSessionIDManager.
	streamableOpts := []server.StreamableHTTPOption{
		server.WithEndpointPath(s.config.EndpointPath),
		server.WithSessionIdManager(&pruneOnTerminateSessionIDManager{
			SessionIdManager: s.vmcpSessionMgr,
			prune:            s.forgetSessionState,
		}),
		server.WithHeartbeatInterval(heartbeatInterval(s.config.HeartbeatInterval)),
		// sessionOwnershipMiddleware answers 404 for an absent or terminated session
		// before the transport runs, so the transport's own cleanup of this pod's
		// copy of that session never happens. The idle timeout reaps it instead. It
		// releases only this pod's copy: the store record is untouched, so a client
		// that returns after being reaped is rehydrated if the session is still
		// valid. Only POSTs count as activity. SessionTTL is the same non-zero
		// value the session storage was built with (see WithDefaults).
		server.WithSessionIdleTimeout(s.config.SessionTTL),
	}
	// Install the pre-dispatch authorization gate only when authz is configured
	// (allow-all otherwise, matching the core admission seam's guard). The gate
	// re-runs the core admission decision for gated methods so a denied tools/call,
	// resources/read, or prompts/get is rejected as HTTP 403 + JSON-RPC 403 before
	// the SDK dispatches it, instead of the SDK's 200 result.
	if s.authzGateEnabled {
		streamableOpts = append(streamableOpts, server.WithCallGate(s.authzCallGate()))
	}
	streamableServer := server.NewStreamableHTTPServer(s.mcpServer, streamableOpts...)

	// Create HTTP mux with separated authenticated and unauthenticated routes
	mux := http.NewServeMux()

	// Unauthenticated health endpoints
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/ping", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleReadiness)
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/api/backends/health", s.handleBackendHealth)

	// Prometheus metrics belong on the dedicated diagnostics listener (see
	// pkg/diagnostics and startDiagnostics below), so that access can be restricted
	// by port: NetworkPolicy matches on port and not on HTTP path, so a shared port
	// makes "allow MCP traffic, deny metrics scraping" impossible to express.
	//
	// During the migration window they are also served here, so an existing scrape
	// configuration keeps working while it is moved; see
	// telemetry.DefaultMetricsOnTransportPort. Once that is off, answer with a 404
	// rather than leaving /metrics to the "/" catch-all, which would hand a scrape
	// to the MCP handler.
	if h := s.transportPortMetricsHandler(); h != nil {
		mux.Handle(diagnostics.MetricsPath, h)
	} else {
		mux.Handle(diagnostics.MetricsPath, diagnostics.NotServedHereHandler())
	}

	// RFC 9728 protected resource metadata.
	// Always register a .well-known handler so OAuth discovery requests get a
	// clean response (404 JSON when auth is off) instead of falling through to
	// the MCP handler, which rejects GETs with a 406 JSON-RPC error that
	// breaks Claude Code's OAuth error parsing.
	wellKnownHandler := auth.NewWellKnownHandler(s.config.AuthInfoHandler)
	mux.Handle("/.well-known/", wellKnownHandler)
	if s.config.AuthInfoHandler != nil {
		slog.Debug("RFC 9728 OAuth protected resource metadata enabled")
	}

	// Register embedded auth server routes if configured
	if s.config.AuthServer != nil {
		s.config.AuthServer.RegisterHandlers(mux)
		slog.Debug("embedded authorization server routes registered")
	}

	// MCP endpoint - middleware chain, in execution order (outermost first):
	//   recovery → body-limit → write-timeout → header-validation →
	//   forwarded-header capture (if PassthroughHeaders is set) →
	//   audit (if configured) → auth (if configured) → MCP-parsing →
	//   telemetry (if configured) → host-guard → call binding →
	//   instructions (if configured) →
	//   classification → session ownership (Legacy only) → handler
	// Rate limiting is a core VMCP decorator rather than an HTTP middleware and
	// runs during tool dispatch inside the handler.
	//
	// Upstream token refresh failures are detected inside AuthMiddleware itself:
	// GetAllUpstreamCredentials returns a non-empty failed-provider map when
	// any upstream refresh fails, and the middleware short-circuits with
	// HTTP 401 + WWW-Authenticate. Audit wraps auth, so those 401s (and every
	// other rejection from the inner chain) still produce an audit event; the
	// authenticated identity and parsed MCP data are read back through the
	// holder carriers (auth.IdentityHolder, mcp.ParsedRequestHolder) that the
	// inner auth/parser middlewares fill.
	//
	// The legacy HTTP authz, annotation-enrichment, and discovery layers have all been
	// removed: every caller now routes through Serve, so authorization is enforced by the
	// core admission seam (#5438) and capability/health filtering by the core, rather than
	// by HTTP middleware.
	//
	// Authorization additionally runs a pre-dispatch CallGate INSIDE the streamable
	// server (installed above only when Authz is configured): it re-runs the core
	// admission decision for tools/call, resources/read, and prompts/get and rejects a
	// denial as HTTP 403 + JSON-RPC 403 before dispatch. The gate runs before the
	// transport's session-existence validation but after the ownership middleware below,
	// and inside the audit middleware, so a denied call is audited with outcome
	// "denied". See call_gate.go.
	//
	// Session ownership is enforced in front of the streamable server, after
	// authentication: a request carrying the Mcp-Session-Id of a session the caller
	// does not own is answered 404 before the transport routes it (stream, DELETE,
	// list, client response, cross-replica rehydration). It therefore also precedes
	// the authorization gate above, so a foreign or unknown session ID gets 404
	// before any 403.
	// See session_ownership.go.

	var mcpHandler = s.sessionOwnershipMiddleware(s.scopeChallengeMiddleware(streamableServer))

	// Classify Modern (2026-07-28) vs Legacy at the decode seam, reject
	// malformed Modern requests before dispatch, and route well-formed Modern
	// requests to the vMCP core (dispatchModern) instead of the SDK. Applied
	// before telemetry (i.e. it runs closer to the handler) so a rejection or a
	// dispatcher 403 is still recorded by the telemetry middleware instead of
	// bypassing it entirely.
	mcpHandler = s.classifyingHandler(mcpHandler)

	// Set the instructions of initialize and server/discover results. Applied
	// outside classification, so it reads the SDK's initialize and
	// server/discover results and the Modern dispatcher's server/discover
	// result alike, and inside the MCP-parsing middleware, whose parse names
	// the request a response answers. vMCP serves Streamable HTTP only, so
	// LegacySSE stays unset: of its GET streams, the middleware reads only
	// one a GET with Last-Event-ID resumes, which may replay a result.
	if s.config.Instructions != nil {
		instructionsMiddleware, err := mcpparser.NewInstructionsMiddleware(
			mcpparser.InstructionsMiddlewareParams{Instructions: *s.config.Instructions})
		if err != nil {
			return nil, fmt.Errorf("invalid instructions configuration: %w", err)
		}
		mcpHandler = instructionsMiddleware(mcpHandler)
	}

	// Enforce access tokens bound to one MCP call. It runs before
	// classification, so Legacy and Modern requests both pass through it, and
	// after auth and parsing, whose identity and parsed request it reads. It
	// is installed whether or not authorization is configured, and runs before
	// session ownership, the CallGate and Cedar: it can only refuse more. See
	// call_binding.go.
	mcpHandler = s.callBindingMiddleware(mcpHandler)

	// DNS-rebinding protection for both MCP revisions. go-sdk's own localhost
	// check only sees Legacy requests that reach StreamableHTTPHandler;
	// classifyingHandler hands Modern requests to dispatchModern, and mcpcompat
	// serves cross-replica Legacy sessions without that handler. Placed where
	// go-sdk's check effectively sat (inside audit and telemetry) so a rejected
	// request is still audited and recorded, for every path alike.
	mcpHandler = loopbackHostGuard(mcpHandler)

	if s.config.TelemetryProvider != nil {
		mcpHandler = s.config.TelemetryProvider.Middleware(s.config.Name, "streamable-http")(mcpHandler)
		slog.Info("telemetry middleware enabled for MCP endpoints")
	}

	// Count tool calls for anonymous usage metrics. It reads the parsed request,
	// so it sits inside the parsing middleware applied below.
	if s.config.UsageMetricsMiddleware != nil {
		mcpHandler = s.config.UsageMetricsMiddleware(mcpHandler)
	}

	// Apply MCP parsing middleware to extract JSON-RPC method from request body.
	// This runs before telemetry so that recordMetrics can label metrics with the
	// actual mcp_method (e.g. "tools/call", "initialize") instead of "unknown".
	// Note: ParsingMiddleware is also composed inside the auth middleware (for audit/authz).
	// The second application here is a no-op because the context already holds a
	// ParsedMCPRequest; it exists only so the telemetry layer works correctly even
	// when auth middleware is nil.
	mcpHandler = mcpparser.ParsingMiddleware(mcpHandler)

	// Apply authentication middleware if configured
	if s.config.AuthMiddleware != nil {
		mcpHandler = s.config.AuthMiddleware(mcpHandler)
		slog.Info("authentication middleware enabled for MCP endpoints")
	}

	// Apply audit middleware if configured. It wraps authentication so auth
	// failures (401) are audited too; the identity for successful requests is
	// read back via the auth.IdentityHolder carrier.
	if s.config.AuditConfig != nil {
		if err := s.config.AuditConfig.Validate(); err != nil {
			return nil, fmt.Errorf("invalid audit configuration: %w", err)
		}
		auditor, err := audit.NewAuditorWithTransport(
			s.config.AuditConfig,
			"streamable-http", // vMCP uses streamable HTTP transport
			audit.WithSubjectEnricher(s.config.AuditSubjectEnricher),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create auditor: %w", err)
		}
		// Stop releases the auditor's log file handle. Without it, a stopped
		// server would keep its audit log path open, and ReopenLogFile would
		// keep reaching it. Once, so a retried Stop does not close it twice.
		closeAuditor := sync.OnceValue(auditor.Close)
		s.shutdownFuncs = append(s.shutdownFuncs, func(context.Context) error {
			if err := closeAuditor(); err != nil {
				return fmt.Errorf("failed to close request auditor: %w", err)
			}
			return nil
		})
		mcpHandler = auditor.Middleware(mcpHandler)
		slog.Info("audit middleware enabled for MCP endpoints")
	}

	mcpHandler = s.applyForwardedHeaderCapture(mcpHandler)

	// Apply Accept header validation (rejects GET requests without Accept: text/event-stream)
	mcpHandler = headerValidatingMiddleware(mcpHandler)

	// Suspend the server write deadline while MCP POST handlers perform bounded
	// backend operations, then re-arm it when a non-streaming response starts.
	// Qualifying SSE connections remain long-lived (see golang/go#16100). Other
	// requests retain the server-level defaultWriteTimeout.
	mcpHandler = transportmiddleware.WriteTimeout(s.config.EndpointPath, defaultWriteTimeout)(mcpHandler)

	// Cap request body size before the MCP parser (and all inner middleware)
	// buffers it via io.ReadAll, rejecting oversized bodies with 413. This is
	// parity with the proxy transports (see pkg/bodylimit). It only bounds the
	// request body and does not affect long-lived SSE response streams.
	mcpHandler = bodylimit.Middleware(bodylimit.DefaultMaxRequestBodySize)(mcpHandler)

	// Apply recovery middleware as outermost (catches panics from all inner middleware)
	mcpHandler = recovery.Middleware(mcpHandler)
	slog.Info("recovery middleware enabled for MCP endpoints")

	mux.Handle("/", mcpHandler)

	return mux, nil
}

// applyForwardedHeaderCapture wraps next with the forwarded-header capture
// middleware when passthrough headers are configured. It copies the allowlisted
// incoming headers into the request context so the backend client forwards them
// to backends (see pkg/vmcp/headerforward). Identity-independent plumbing: its
// position relative to auth is immaterial, but it must wrap every MCP request,
// not only the one that creates the session, so a request that omits a header
// does not inherit the session creator's value. No-op when the allowlist is
// empty.
func (s *Server) applyForwardedHeaderCapture(next http.Handler) http.Handler {
	if len(s.config.PassthroughHeaders) == 0 {
		return next
	}
	slog.Info("forwarded-header capture enabled for MCP endpoints", "headers", s.config.PassthroughHeaders)
	return headerforward.CaptureMiddleware(s.config.PassthroughHeaders)(next)
}

// Start starts the Virtual MCP Server and begins serving requests.
func (s *Server) Start(ctx context.Context) error {
	// Build the HTTP handler (middleware chain, routes, mux)
	handler, err := s.Handler(ctx)
	if err != nil {
		return fmt.Errorf("failed to build handler: %w", err)
	}

	// Create HTTP server
	addr := fmt.Sprintf("%s:%d", s.config.Host, s.config.Port)
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
		MaxHeaderBytes:    defaultMaxHeaderBytes,
	}

	// Start the diagnostics listener before the MCP listener, matching the
	// runner's ordering (pkg/runner/runner.go), so a failure here has nothing to
	// unwind: nothing has bound or started serving MCP traffic yet. Starting it
	// after Serve, as an earlier version of this method did, left a window where
	// an error here returned from Start with the MCP listener already accepting
	// connections in its background goroutine and s.ready never closed --
	// anything blocked on Ready() would hang forever.
	//
	// A failure here is fatal to Start, matching the runner's choice for the
	// same tradeoff: metrics are opt-in, so failing loudly at startup beats
	// silently shipping without the observability #6271 exists to provide. This
	// is deliberately harder to hit than it looks -- diagnostics.Server.bind
	// itself retries when the configured port is merely occupied, so what
	// reaches here is either a genuinely invalid configuration or a machine with
	// no ports left, not routine contention.
	if err := s.startDiagnostics(); err != nil {
		return err
	}

	// Create listener (allows port 0 to bind to random available port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		// Diagnostics already started above; without this, a failure here would
		// leak its listener and background goroutine, since nothing else on this
		// path calls Stop.
		if stopErr := s.stopDiagnostics(ctx); stopErr != nil {
			slog.Warn("failed to stop diagnostics server after listener creation failed", "error", stopErr)
		}
		return fmt.Errorf("failed to create listener: %w", err)
	}

	s.listenerMu.Lock()
	s.listener = listener
	s.listenerMu.Unlock()

	actualAddr := listener.Addr().String()
	slog.Info("starting Virtual MCP Server", "address", actualAddr, "endpoint", s.config.EndpointPath)
	slog.Info("health endpoints available",
		"health", actualAddr+"/health",
		"ping", actualAddr+"/ping",
		"status", actualAddr+"/status",
		"backends_health", actualAddr+"/api/backends/health")

	// Start server in background
	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("HTTP server error: %w", err)
		}
	}()

	// Signal that the server is ready (listener created and serving started)
	s.readyOnce.Do(func() {
		close(s.ready)
	})

	// The backend health monitor is owned by the core (built and started in core.New, stopped
	// in core.Close), so the server no longer starts or stops it here.

	// Evict sessions whose backends are dropped from a dynamic registry so their
	// lingering per-session connections (e.g. SSE streams) are reclaimed promptly
	// (#6546). Runs independently of status reporting; a no-op for static registries.
	if _, isDynamic := s.backendRegistry.(vmcp.DynamicRegistry); isDynamic && s.vmcpSessionMgr != nil {
		reconcileCtx, reconcileCancel := context.WithCancel(ctx)
		go s.reconcileSessionsOnRegistryChange(reconcileCtx, s.pollInterval())
		s.shutdownFuncs = append(s.shutdownFuncs, func(context.Context) error {
			reconcileCancel()
			return nil
		})
	}

	// Start status reporter if configured
	if s.statusReporter != nil {
		shutdown, err := s.statusReporter.Start(ctx)
		if err != nil {
			return fmt.Errorf("failed to start status reporter: %w", err)
		}
		s.shutdownFuncs = append(s.shutdownFuncs, shutdown)

		// Create internal context for status reporting goroutine lifecycle
		// This ensures the goroutine is cleaned up on all exit paths
		statusReportingCtx, statusReportingCancel := context.WithCancel(ctx)

		// Prepare status reporting config
		statusConfig := DefaultStatusReportingConfig()
		statusConfig.Reporter = s.statusReporter
		if s.config.StatusReportingInterval > 0 {
			statusConfig.Interval = s.config.StatusReportingInterval
		}

		// Start periodic status reporting in background
		go s.periodicStatusReporting(statusReportingCtx, statusConfig)

		// Append cancel function to shutdownFuncs for cleanup
		// Done after starting goroutine to avoid race if Stop() is called immediately
		s.shutdownFuncs = append(s.shutdownFuncs, func(context.Context) error {
			statusReportingCancel()
			return nil
		})
	}

	// Wait for either context cancellation or server error
	select {
	case <-ctx.Done():
		slog.Info("context cancelled, shutting down server")
		return s.Stop(context.Background())
	case err := <-errCh:
		// HTTP server error - log and tear down cleanly
		slog.Error("hTTP server error", "error", err)
		return errors.Join(err, s.Stop(context.Background()))
	}
}

// Stop gracefully stops the Virtual MCP Server.
// It allows up to 10 seconds (or ctx's earlier deadline) for the owned HTTP server
// to drain, then releases resources. This bounds HTTP draining, not total cleanup.
// If draining fails, Stop returns without force-closing active connections or
// releasing request-used resources. Cleanup remains pending; callers may retry
// Stop serially with a fresh context after an incomplete drain. Stop does not
// support arbitrary repeated or concurrent calls.
// Embedders using Handler must fully drain their hosting HTTP server before Stop.
// Stop also closes the request auditor of every handler Handler built, so
// requests a hosting server still serves afterwards are not audited.
func (s *Server) Stop(ctx context.Context) error {
	slog.Info("stopping Virtual MCP Server")

	var errs []error

	// Stop HTTP server (this internally closes the listener)
	if s.httpServer != nil {
		// Create shutdown context with timeout
		shutdownCtx, cancel := context.WithTimeout(ctx, defaultShutdownTimeout)
		defer cancel()

		err := s.httpServer.Shutdown(shutdownCtx)

		// Shutdown closes the listener even if draining active requests fails.
		s.listenerMu.Lock()
		s.listener = nil
		s.listenerMu.Unlock()

		if err != nil {
			return fmt.Errorf("failed to shutdown HTTP server: %w", err)
		}
	}

	if err := s.stopDiagnostics(ctx); err != nil {
		errs = append(errs, err)
	}

	// The backend health monitor is stopped by core.Close (the core owns it); Serve registered
	// a shutdown function that closes the core, run in the loop below.

	// Run shutdown functions (e.g., status reporter cleanup, future components)
	for _, shutdown := range s.shutdownFuncs {
		if err := shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("failed to execute shutdown function: %w", err))
		}
	}

	// Stop session manager after HTTP server shutdown
	if s.sessionManager != nil {
		if err := s.sessionManager.Stop(); err != nil {
			errs = append(errs, fmt.Errorf("failed to stop session manager: %w", err))
		}
	}

	// Close session data storage last: HTTP server is down (no new in-flight requests),
	// all other components have stopped (no further restore or liveness checks).
	if s.sessionDataStorage != nil {
		if err := s.sessionDataStorage.Close(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close session data storage: %w", err))
		}
	}

	if len(errs) > 0 {
		slog.Error("errors during shutdown", "errors", errs)
		return errors.Join(errs...)
	}

	slog.Info("virtual MCP Server stopped")
	return nil
}

// Address returns the server's actual listen address.
// If the server is started with port 0, this returns the actual bound port.
func (s *Server) Address() string {
	s.listenerMu.RLock()
	defer s.listenerMu.RUnlock()

	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return fmt.Sprintf("%s:%d", s.config.Host, s.config.Port)
}

// handleHealth handles /health and /ping HTTP requests.
// Returns 200 OK if the server is running and able to respond.
//
// Security Note: This endpoint is unauthenticated and intentionally minimal.
// It only confirms the HTTP server is responding. No version information,
// session counts, or operational metrics are exposed to prevent information
// disclosure in multi-tenant scenarios.
//
// For operational monitoring, implement an authenticated /metrics endpoint
// that requires proper authorization.
func (*Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	response := map[string]string{
		"status": "ok",
	}

	w.Header().Set("Content-Type", "application/json")
	// Always send 200 OK - even if JSON encoding fails below, the server is responding
	w.WriteHeader(http.StatusOK)

	// Encode response. If this fails (extremely unlikely for simple map[string]string),
	// the 200 OK status has already been sent above.
	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode health response", "error", err)
	}
}

// handleReadiness handles /readyz HTTP requests for Kubernetes readiness probes.
//
// In dynamic mode (K8s with outgoingAuth.source: discovered), this endpoint gates
// readiness on the controller-runtime manager's cache sync status. The pod will
// not be marked ready until the manager has populated its cache with current
// backend information from the MCPGroup.
//
// In static mode (CLI or K8s with inline backends), this always returns 200 OK
// since there's no cache to sync.
//
// Design Pattern:
// This follows the same readiness gating pattern used by cert-manager and ArgoCD:
// - /health: Always returns 200 if server is responding (liveness probe)
// - /readyz: Returns 503 until caches synced, then 200 (readiness probe)
//
// K8s Configuration:
//
//	readinessProbe:
//	  httpGet:
//	    path: /readyz
//	    port: 4483
//	  initialDelaySeconds: 5
//	  periodSeconds: 5
//	  timeoutSeconds: 5
func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	// Static mode: always ready (no watcher, no cache to sync)
	if s.config.Watcher == nil {
		response := map[string]string{
			"status": "ready",
			"mode":   "static",
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			slog.Error("failed to encode readiness response", "error", err)
		}
		return
	}

	// Dynamic mode: gate readiness on cache sync
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if !s.config.Watcher.WaitForCacheSync(ctx) {
		// Cache not synced yet - return 503 Service Unavailable
		response := map[string]string{
			"status": "not_ready",
			"mode":   "dynamic",
			"reason": "cache_sync_pending",
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		if err := json.NewEncoder(w).Encode(response); err != nil {
			slog.Error("failed to encode readiness response", "error", err)
		}
		return
	}

	// Cache synced - ready to serve requests
	response := map[string]string{
		"status": "ready",
		"mode":   "dynamic",
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Error("failed to encode readiness response", "error", err)
	}
}

// MCPServer returns the underlying mcpcompat *server.MCPServer instance
// servicing this vMCP server's /mcp endpoint.
//
// Intended for embedders that wrap the vMCP composer in their own pipeline and
// need to drive SDK-level operations (such as RequestElicitation) against the
// same server that handles incoming client traffic. A parallel MCPServer
// constructed by the embedder will not work: ClientSession correlation is
// keyed to the server that received the initialize request.
//
// Trust boundary: this accessor is in-process only; the returned pointer is
// the same instance for the lifetime of the Server and is safe for concurrent
// use per mcpcompat guarantees.
//
// Safe operations include RequestElicitation against an active session,
// registering observability hooks, and reading registered
// tools/resources/prompts. Callers MUST NOT call shutdown/close or alter the
// serving lifecycle; that is owned by (*Server).Start and (*Server).Stop.
// Callers SHOULD prefer per-session tool registration over global
// AddTool/SetTools: globally registered tools are served to every session and
// bypass vMCP's per-session capability scoping (they still pass through the
// HTTP auth/authz chain).
//
// Elicitation callers must:
//   - Propagate the inbound request ctx so ClientSession resolves, and pass a
//     bounded deadline; RequestElicitation blocks on the remote client.
//   - Ensure the connected client advertised the "elicitation" capability
//     during initialize.
//   - Handle accept / decline / cancel responses distinctly per MCP 2025-06-18;
//     keep requestedSchema as a flat object of primitives (string / number /
//     integer / boolean / enum), which is what conforming clients accept.
//   - Never include secrets, credentials, tokens, or internal addressing
//     (backend IDs, pod names, routing-table entries) in the prompt message
//     or schema: elicitation payloads are surfaced to end-user clients.
func (s *Server) MCPServer() *server.MCPServer {
	return s.mcpServer
}

// Ready returns a channel that is closed when the server is ready to accept connections.
// This is useful for testing and synchronization.
func (s *Server) Ready() <-chan struct{} {
	return s.ready
}

// setSessionResourcesDirect sets resources directly on the session via the SessionWithResources
// interface, analogous to setSessionToolsDirect for resources.
func setSessionResourcesDirect(session server.ClientSession, resources []server.ServerResource) error {
	sessionWithResources, ok := session.(server.SessionWithResources)
	if !ok {
		return fmt.Errorf("session does not support per-session resources")
	}

	existing := sessionWithResources.GetSessionResources()
	resourceMap := make(map[string]server.ServerResource, len(existing)+len(resources))
	for k, v := range existing {
		resourceMap[k] = v
	}
	for _, res := range resources {
		resourceMap[res.Resource.URI] = res
	}
	sessionWithResources.SetSessionResources(resourceMap)
	return nil
}

// setSessionResourceTemplatesDirect sets resource templates directly on the session via
// the SessionWithResourceTemplates interface, analogous to setSessionResourcesDirect for
// resource templates. Keyed by URI template string.
func setSessionResourceTemplatesDirect(session server.ClientSession, templates []server.ServerResourceTemplate) error {
	sessionWithTemplates, ok := session.(server.SessionWithResourceTemplates)
	if !ok {
		return fmt.Errorf("session does not support per-session resource templates")
	}

	existing := sessionWithTemplates.GetSessionResourceTemplates()
	templateMap := make(map[string]server.ServerResourceTemplate, len(existing)+len(templates))
	for k, v := range existing {
		templateMap[k] = v
	}
	for _, tmpl := range templates {
		templateMap[tmpl.Template.URITemplate] = tmpl
	}
	sessionWithTemplates.SetSessionResourceTemplates(templateMap)
	return nil
}

// setSessionPromptsDirect sets prompts directly on the session via the SessionWithPrompts
// interface, analogous to setSessionResourcesDirect for prompts.
func setSessionPromptsDirect(session server.ClientSession, prompts []server.ServerPrompt) error {
	sessionWithPrompts, ok := session.(server.SessionWithPrompts)
	if !ok {
		return fmt.Errorf("session does not support per-session prompts")
	}

	existing := sessionWithPrompts.GetSessionPrompts()
	promptMap := make(map[string]server.ServerPrompt, len(existing)+len(prompts))
	for k, v := range existing {
		promptMap[k] = v
	}
	for _, p := range prompts {
		promptMap[p.Prompt.Name] = p
	}
	sessionWithPrompts.SetSessionPrompts(promptMap)
	return nil
}

// setSessionToolsDirect sets tools directly on the session via the SessionWithTools
// interface, bypassing MCPServer.AddSessionTools. This avoids sending notifications
// through the session's notification channel, which would accumulate as stale
// messages during session registration (the notification goroutine from the
// initialize request has already exited at that point).
func setSessionToolsDirect(session server.ClientSession, tools []server.ServerTool) error {
	sessionWithTools, ok := session.(server.SessionWithTools)
	if !ok {
		return fmt.Errorf("session does not support per-session tools")
	}

	// Merge with any existing tools (preserves tools set by earlier calls)
	existing := sessionWithTools.GetSessionTools()
	toolMap := make(map[string]server.ServerTool, len(existing)+len(tools))
	for k, v := range existing {
		toolMap[k] = v
	}
	for _, tool := range tools {
		toolMap[tool.Tool.Name] = tool
	}
	sessionWithTools.SetSessionTools(toolMap)
	return nil
}

// lazyInjectSessionTools injects tools into the SDK ephemeral session for sessions
// that were reconstructed from Redis on a different pod (cross-pod session sharing),
// and for sessions whose tool store is empty, such as one whose backends were all
// pending when it started.
//
// When a client connects to pod B with an existing session ID (established on pod A),
// the SDK creates an ephemeral session with no tools because OnRegisterSession only fires
// during Initialize, which the client doesn't re-send to pod B. This method is called
// from OnBeforeListTools and OnBeforeCallTool hooks to lazily inject the tools before
// the SDK handler reads from the per-session tool store.
//
// For sessions initialized on this pod with tools (normal case), tools are already in
// the store (set by setSessionToolsDirect during OnRegisterSession); this method is a
// no-op.
func (s *Server) lazyInjectSessionTools(ctx context.Context) {
	sess := server.ClientSessionFromContext(ctx)
	if sess == nil {
		return
	}
	sessionWithTools, ok := sess.(server.SessionWithTools)
	if !ok {
		return
	}
	if len(sessionWithTools.GetSessionTools()) > 0 {
		return // tools already registered (normal pod-local case)
	}
	sessionID := sess.SessionID()
	// Listing the tools may reach the backends, so the session's DELETE
	// cancels it like any other request (see openRequests).
	ctx, end := s.openRequests.begin(ctx, sessionID)
	defer end()
	if ctx.Err() != nil {
		return
	}

	// Re-derive the tool set the same way registration did, so cross-pod re-injection
	// matches the advertised set: a fresh core.ListTools for the request identity (the core
	// is stateless, so re-deriving on pod B is the cache-miss equivalent of the
	// once-per-session registration call), optimizer-wrapped into find_tool/call_tool when
	// the optimizer is enabled — via serveSessionTools, the same helper registration uses.
	//
	// Note: this lists under the CURRENT request identity, not the session's bound identity.
	// They are the same principal (issuer and subject): sessionOwnershipMiddleware rejects any
	// other principal before the transport rehydrates the session, so the advertised set is identical across
	// pods. The call-time binding check (enforceSessionBinding, run before
	// core.CallTool/ReadResource) remains a second layer for embedders without that middleware.
	identity, _ := auth.IdentityFromContext(ctx)
	adaptedTools, backendByName, err := s.serveSessionTools(ctx, sessionID, identity)
	if err != nil || len(adaptedTools) == 0 {
		slog.Debug("lazyInjectSessionTools: no tools available for session", "session_id", sessionID)
		return
	}
	if err := setSessionToolsDirect(sess, adaptedTools); err != nil {
		slog.Warn("lazyInjectSessionTools: failed to inject tools", "session_id", sessionID, "error", err)
		return
	}
	if backendByName != nil {
		s.recordSessionToolBackends(sessionID, backendByName)
	}
}

// handleSessionRegistration processes a new MCP session registration.
// It fires AFTER the session is registered in the SDK.
func (s *Server) handleSessionRegistration(
	ctx context.Context,
	session server.ClientSession,
) {
	// Error is logged and handled within handleSessionRegistrationImpl.
	// The session is terminated on failure; no further action needed here.
	_ = s.handleSessionRegistrationImpl(ctx, session)
}

// handleSessionRegistrationImpl handles session registration.
//
// It is invoked from handleSessionRegistration and:
//  1. Creates a MultiSession with real backend HTTP connections via CreateSession().
//  2. Retrieves SDK-format tools and resources with session-scoped routing handlers.
//  3. Registers backend tools, composite tools, and resources with the SDK for the session.
//
// Tool and resource calls are routed directly through the session's backend connections
// rather than through a global router.
// Composite tool executors use the shared backend client and router.
//
// # Current capability surface
//
//   - Optimizer mode: when configured, all tools (backend + composite) are
//     indexed into the optimizer and only find_tool/call_tool are exposed,
//     using session-scoped tool handlers.
//
//   - Prompts: injected per session via SessionWithPrompts, mirroring resources;
//     see injectCoreSessionCapabilities.
func (s *Server) handleSessionRegistrationImpl(ctx context.Context, session server.ClientSession) (retErr error) {
	sessionID := session.SessionID()
	slog.Debug("creating session-scoped backends", "session_id", sessionID)

	// Defer cleanup: if any error occurs, terminate the session and log failures.
	defer func() {
		if retErr != nil {
			s.forgetSessionState(sessionID)
			if _, termErr := s.vmcpSessionMgr.Terminate(sessionID); termErr != nil {
				slog.Warn("failed to clean up session after error",
					"session_id", sessionID,
					"error", termErr,
					"original_error", retErr)
			}
		}
	}()

	// NOTE: this hook runs synchronously inside the initialize dispatch (the
	// mcpcompat shim's sessionDispatchMiddleware calls registerAndSync before the
	// initialize result is returned), so the session record, including its owner,
	// is complete before the client receives the Mcp-Session-Id header. The
	// session-ownership middleware relies on this: it rejects a record that has
	// no owner yet. Any error below terminates the session before the response is
	// written; the client still receives the session ID, and its next request on
	// it is answered 404 so it re-initializes.
	//
	// The list_changed sink is built here, before CreateSession, so it can be
	// threaded through to every backend connector this session opens (#5748).
	// Capture BOTH the caller identity AND the per-request forwarded headers from
	// the registration context: the asynchronous resync re-enumerates backends
	// through the same identity+header-keyed path a live request uses (cache key
	// and outbound backend auth are derived from the context, not passed
	// explicitly), so it must reconstruct a faithful context or it would
	// enumerate unauthenticated. See buildListChangedSink.
	identity, _ := auth.IdentityFromContext(ctx)
	forwardedHeaders := headerforward.ForwardedHeadersFromContext(ctx)
	sink, toolsResyncWorker := s.buildListChangedSink(sessionID, session, identity, forwardedHeaders)
	if _, retErr = s.vmcpSessionMgr.CreateSession(ctx, sessionID, sink); retErr != nil {
		slog.Error("failed to create session-scoped backends",
			"session_id", sessionID,
			"error", retErr)
		return retErr
	}

	// Register the session's tools resync worker for backend-health-driven
	// fan-out (#5786, serve_health_resync.go) as soon as the session exists:
	// a health change firing during the capability injection below then
	// triggers a (coalesced) re-derivation rather than being missed. That
	// early registration means a fan-out can run the worker's SetSessionTools
	// (replace) concurrently with injectCoreSessionCapabilities' merge below;
	// both derive from the live health-filtered core view and the SDK tool
	// store is internally locked, so the overlap is benign and self-heals on
	// the next fan-out. The error-path defer above deregisters alongside
	// Terminate.
	//
	// Optimizer-mode sessions are not registered: the health fan-out is a
	// no-op there (#5786 PR1 is passthrough-only, see
	// resyncSessionsOnBackendHealthChange), so registering would only retain
	// the worker closure until termination. The optimizer-mode follow-up (PR2)
	// removes this gate together with the fan-out's.
	//
	// Also gated on health monitoring being enabled: with no monitor there is
	// no OnChange subscription (see Serve), so the registration could never be
	// triggered. It would only retain its worker closure (SDK session, captured
	// identity and forwarded headers), and with no fan-out the lazy liveness
	// prune would never run for a session the cache sweep does not reclaim.
	if s.optimizerFactory == nil && s.backendHealth() != nil {
		s.healthResync.add(sessionID, toolsResyncWorker)
	}

	// The core is the single authoritative aggregation: source the advertised tool/resource
	// set from core.ListTools/ListResources (called once per session here) and install
	// handlers that route through the core. CreateSession above still establishes the bound
	// session record (identity binding, TTL, Validate). The returned error becomes retErr
	// (named return), so the defer terminates the session on failure.
	return s.injectCoreSessionCapabilities(ctx, session)
}

// backendHealth returns the core-owned backend health reporter, or nil when health
// monitoring is disabled (the core owns the monitor's lifecycle; #5443 reversal). The
// s.core nil guard is defensive: a Serve-built server always has a non-nil core.
func (s *Server) backendHealth() health.Reporter {
	if s.core == nil {
		return nil
	}
	return s.core.BackendHealth()
}

// GetBackendHealthStatus returns the health status of a specific backend.
// Returns error if health monitoring is disabled or backend not found.
func (s *Server) GetBackendHealthStatus(backendID string) (vmcp.BackendHealthStatus, error) {
	healthMon := s.backendHealth()

	if healthMon == nil {
		return vmcp.BackendUnknown, fmt.Errorf("health monitoring is disabled")
	}
	return healthMon.GetBackendStatus(backendID)
}

// GetBackendHealthState returns the full health state of a specific backend.
// Returns error if health monitoring is disabled or backend not found.
func (s *Server) GetBackendHealthState(backendID string) (*health.State, error) {
	healthMon := s.backendHealth()

	if healthMon == nil {
		return nil, fmt.Errorf("health monitoring is disabled")
	}
	return healthMon.GetBackendState(backendID)
}

// GetAllBackendHealthStates returns the health states of all backends.
// Returns empty map if health monitoring is disabled.
func (s *Server) GetAllBackendHealthStates() map[string]*health.State {
	healthMon := s.backendHealth()

	if healthMon == nil {
		return make(map[string]*health.State)
	}
	return healthMon.GetAllBackendStates()
}

// GetHealthSummary returns a summary of backend health across all backends.
// Returns zero-valued summary if health monitoring is disabled.
func (s *Server) GetHealthSummary() health.Summary {
	healthMon := s.backendHealth()

	if healthMon == nil {
		return health.Summary{}
	}
	return healthMon.GetHealthSummary()
}

// BackendHealthResponse represents the health status response for all backends.
type BackendHealthResponse struct {
	// MonitoringEnabled indicates if health monitoring is active.
	MonitoringEnabled bool `json:"monitoring_enabled"`

	// Summary provides aggregate health statistics.
	// Only populated if MonitoringEnabled is true.
	Summary *health.Summary `json:"summary,omitempty"`

	// Backends contains the detailed health state of each backend.
	// Only populated if MonitoringEnabled is true.
	Backends map[string]*health.State `json:"backends,omitempty"`
}

// handleBackendHealth handles /api/backends/health HTTP requests.
// Returns 200 OK with backend health information.
//
// Security Note: This endpoint is unauthenticated and may expose backend topology.
// Consider applying authentication middleware if operating in multi-tenant mode.
func (s *Server) handleBackendHealth(w http.ResponseWriter, _ *http.Request) {
	healthMon := s.backendHealth()

	response := BackendHealthResponse{
		MonitoringEnabled: healthMon != nil,
	}

	if healthMon != nil {
		summary := s.GetHealthSummary()
		response.Summary = &summary
		response.Backends = s.GetAllBackendHealthStates()
	}

	// Encode response before writing headers to ensure encoding succeeds
	data, err := json.Marshal(response)
	if err != nil {
		slog.Error("failed to encode backend health response", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(data); err != nil {
		slog.Error("failed to write backend health response", "error", err)
	}
}

// notAcceptableBody is the JSON-RPC error returned when a GET request is missing
// the Accept: text/event-stream header required by the Streamable HTTP transport.
var notAcceptableBody = []byte(
	`{"jsonrpc":"2.0","id":"server-error","error":` +
		`{"code":-32600,"message":"Not Acceptable: Client must accept text/event-stream"}}`,
)

// headerValidatingMiddleware rejects GET requests that do not include
// Accept: text/event-stream, as required by the MCP Streamable HTTP transport spec.
func headerValidatingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet &&
			!strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotAcceptable)
			if _, err := w.Write(notAcceptableBody); err != nil {
				slog.Error("failed to write not-acceptable response", "error", err)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}
