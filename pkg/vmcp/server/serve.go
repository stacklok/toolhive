// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	asrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/telemetry"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
	"github.com/stacklok/toolhive/pkg/vmcp/server/sessionmanager"
)

// ServerConfig holds the transport-only runtime configuration for Serve.
//
// It carries the subset of the legacy server.Config that configures the HTTP/SDK
// runtime, plus the cross-cutting TelemetryProvider/AuditConfig/AuditSubjectEnricher/AuditLogger that are consumed
// by both the core (core.New) and the transport (Serve) — not a clean partition.
// The fields the core exclusively owns (Aggregator, Router, BackendClient, Authz,
// composite-tool WorkflowDefs) live on core.Config instead and are absent here.
// One collaborator is shared rather than core-owned, so it appears on both
// configs: BackendRegistry (the Serve session layer also enumerates backends when
// creating a session). The composition root passes the same BackendRegistry
// instance to both core.New and Serve and assembles SessionManagerConfig.
//
// The name intentionally stutters as server.ServerConfig: it is mandated by the
// New/Serve split, and the package's existing Config is the legacy transport
// config being decomposed, so it cannot be reused for this transport-only type.
//
//nolint:revive // exported-stutter is intentional; see the doc comment above.
type ServerConfig struct {
	// ScopeAuthorization supplies discovery requirements. Direct Serve embedders must
	// also pass this policy to core.New; New wires both sides automatically.
	ScopeAuthorization *vmcp.ScopeAuthorizationConfig
	ScopeChallenge     *ScopeChallengeConfig

	// Name and Version are exposed in the MCP protocol via the mcp-go server.
	Name    string
	Version string

	// GroupRef is the name of the MCPGroup containing backend workloads, used for
	// operational visibility in the status endpoint and logging.
	GroupRef string

	// Host is the bind address (default: "127.0.0.1").
	Host string

	// Port is the bind port. A zero value means "let the OS assign a random port".
	Port int

	// EndpointPath is the MCP endpoint path (default: "/mcp").
	EndpointPath string

	// SessionTTL is the session time-to-live duration (default: 30 minutes).
	SessionTTL time.Duration

	// HeartbeatInterval configures the SSE keep-alive ping interval on GET
	// connections (default: 30s when zero).
	HeartbeatInterval time.Duration

	// AuthMiddleware is the optional authentication middleware applied to MCP routes.
	// If nil, no authentication is required.
	AuthMiddleware func(http.Handler) http.Handler

	// AuthInfoHandler is the optional handler for the
	// /.well-known/oauth-protected-resource endpoint.
	AuthInfoHandler http.Handler

	// PassthroughHeaders is an allowlist of incoming client header names the vMCP
	// forwards, unchanged, to every backend it calls (see headerforward.CaptureMiddleware).
	// Empty disables capture.
	PassthroughHeaders []string

	// Instructions sets the instructions of the initialize and server/discover
	// results. If nil, they are returned as produced.
	Instructions *instructions.Config

	// AuthServer is the optional embedded authorization server. When non-nil, its
	// routes are registered on the mux alongside the protected resource metadata.
	AuthServer *asrunner.EmbeddedAuthServer

	// StatusReportingInterval is the interval for reporting status updates.
	// If zero, the default reporting interval is used.
	StatusReportingInterval time.Duration

	// StatusReporter enables the vMCP runtime to report operational status.
	// If nil, status reporting is disabled.
	StatusReporter vmcp.StatusReporter

	// Watcher is the optional Kubernetes backend watcher for dynamic mode, used by
	// the /readyz endpoint to gate readiness on cache sync.
	Watcher Watcher

	// BackendRegistry enumerates the configured backends. It is a shared
	// collaborator: the core (core.Config.BackendRegistry) consumes it for
	// capability aggregation, and the Serve session layer consumes it here — when
	// the OnRegisterSession hook fires, sessionmanager.CreateSession lists the
	// registry's backends to open the session's backend connections. The
	// composition root passes the same instance to both core.New and Serve.
	BackendRegistry vmcp.BackendRegistry

	// SessionStorage configures the session storage backend. When nil or provider is
	// "memory", local in-process storage is used.
	SessionStorage *vmcpconfig.SessionStorageConfig

	// SessionManagerConfig is the pre-built construction config for the vMCP session
	// manager (sessionmanager.New). FactoryConfig.Base is the required underlying
	// MultiSessionFactory; the config also carries the optimizer factory/config, the
	// telemetry provider, the session-cache capacity, and the AdvertiseFromCore flag.
	// Required; Serve returns an error when it is nil. Composite-tool workflows are
	// NOT carried here — they are core-owned (core.Config.WorkflowDefs, validated in
	// core.New).
	//
	// Caller responsibility (AC2, the single-aggregation contract): FactoryConfig.Base
	// MUST be constructed WITHOUT a session.WithAggregator option on the Serve path. On
	// this path the core is the single source of truth — session registration sources the
	// advertised set from core.ListTools/ListResources and routes calls through the core
	// (handleSessionRegistrationImpl/serve_handlers.go); the factory's role is reduced to
	// opening the session's backend connections and binding identity. A factory that also
	// aggregates would produce a second, divergent capability set (drift) whose routing
	// table this path discards — exactly the double-aggregation AC2 forbids. This is an
	// unenforced contract today because no production composition root wires the Serve path
	// yet; it becomes load-bearing when one does.
	//
	// Caller responsibility (optimizer): to enable the optimizer on the Serve path, set
	// FactoryConfig.OptimizerConfig/OptimizerFactory AND FactoryConfig.AdvertiseFromCore.
	// Serve then builds a per-session optimizer over the core's tools (serve_optimizer.go).
	// sessionmanager.New rejects an optimizer without AdvertiseFromCore, so a composition
	// root that forgets the flag fails at startup instead of double-indexing the shared
	// FTS5 store (see FactoryConfig.AdvertiseFromCore).
	SessionManagerConfig *sessionmanager.FactoryConfig

	// TelemetryProvider is the cross-cutting telemetry provider (also consumed by
	// core.New). If nil, no telemetry is recorded.
	TelemetryProvider *telemetry.Provider

	// UsageMetricsMiddleware is the optional anonymous usage metrics middleware,
	// applied inside the MCP parsing middleware. If nil, no usage is reported.
	// ToolHive's own entry points set it (pkg/vmcp/cli); embedders should leave
	// it nil (see docs/arch/vmcp-library.md).
	UsageMetricsMiddleware func(http.Handler) http.Handler

	// AuditConfig is the cross-cutting audit configuration (also consumed by
	// core.New). If nil, no audit logging is performed.
	AuditConfig *audit.Config

	// AuditSubjectEnricher optionally adds embedder-supplied subjects to the
	// per-request MCP audit events. Set the same enricher on
	// core.Config.AuditSubjectEnricher so composite-tool workflow events carry
	// them too. It has no effect when AuditConfig is nil.
	AuditSubjectEnricher audit.SubjectEnricher

	// AuditLogger optionally receives the per-request MCP audit events instead
	// of the auditor's own stdout or log file logger. Set the same logger on
	// core.Config.AuditLogger so composite-tool workflow events go to it too.
	// It has no effect when AuditConfig is nil, and is rejected together with
	// AuditConfig.LogFile. See audit.WithLogger.
	AuditLogger *slog.Logger

	// AuditActorResolver optionally puts the per-request MCP auditor in
	// builder mode. Set the same resolver on core.Config.AuditActorResolver so
	// composite-tool workflow events are built for the same actor. It has no
	// effect when AuditConfig is nil. See audit.WithActorResolver.
	AuditActorResolver coreaudit.ActorResolver

	// AuditRefusalLimiter optionally bounds the refusals the per-request MCP
	// auditor writes in builder mode. It needs AuditActorResolver and has no
	// effect when AuditConfig is nil. See audit.WithRefusalLimiter.
	AuditRefusalLimiter *coreaudit.RefusalLimiter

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

// Serve is the transport-side entry point of the New/Serve split: it wraps an
// already-constructed core [core.VMCP] and returns the existing *Server.
//
// At this phase Serve constructs the self-contained transport pieces — it applies
// the transport defaults (mirroring server.New), builds the mcp-go server, and wires
// the core's Close into the server's shutdown sequence — plus the SDK session layer:
// the three session hooks and the two-phase session-creation wiring (the transport
// session manager, the session data storage backend, and the vMCP session manager).
// It does NOT build the route mux or the HTTP lifecycle here — those remain in the
// carried-forward (*Server).Handler/Start/Stop, which register the unauthenticated
// routes (/health, /ping, /readyz, /status, /api/backends/health, the metrics and
// .well-known endpoints, and any embedded auth-server routes) when Serve's *Server
// is served.
//
// The authenticated middleware chain is produced by the shared (*Server).Handler that
// the Serve-built *Server already uses, with the authz and annotation-enrichment layers
// guarded off via a nil AuthzMiddleware (#5441); authorization moves to the core
// admission seam (#5438). The injected core is stored on the *Server, which makes the
// "/" MCP route serveable: the shared Handler guards the discovery middleware to the
// legacy path (s.core == nil), and on the Serve path session registration and request
// handlers call the core directly (#5442). The last transport subsystems — the embedded
// AS runner routes, the status reporter (and its periodic goroutine), and the optimizer
// cleanup — are driven from the carried-forward shared (*Server).Handler/Start/Stop using
// the fields Serve populates from ServerConfig below. The backend health monitor is owned
// by the core (built/started in core.New, stopped in core.Close); Serve neither constructs
// nor starts it, and the status reporter reads it back through the core (#5443 reversal).
//
// Serve returns a vmcp.ErrInvalidConfig-wrapped error for a nil cfg, a nil core, a
// nil required collaborator (SessionManagerConfig or BackendRegistry), or a
// CallBinding that callbinding.New did not build. The session
// hooks close over the constructed *Server, so they are registered after it is
// assembled.
//
// Contract: the returned *Server has a live session manager, backend registry, and core,
// but a nil discovery manager, router, and backend client — the request path goes
// through the core, so those legacy collaborators are unused on the Serve path. The
// shared Handler skips the discovery middleware when s.core != nil, so serving the "/"
// MCP route no longer nil-derefs. The embedded AS runner routes, the status reporter, and
// the optimizer cleanup are driven from the shared Handler/Start/Stop via the fields Serve
// populates from ServerConfig; the backend health monitor is owned by the core (#5443).
func Serve(ctx context.Context, v core.VMCP, cfg *ServerConfig) (*Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nil server config", vmcp.ErrInvalidConfig)
	}
	if v == nil {
		return nil, fmt.Errorf("%w: VMCP is required", vmcp.ErrInvalidConfig)
	}
	if cfg.SessionManagerConfig == nil {
		return nil, fmt.Errorf("%w: SessionManagerConfig is required", vmcp.ErrInvalidConfig)
	}
	if cfg.BackendRegistry == nil {
		// Required: the OnRegisterSession hook enumerates the registry to open the
		// session's backend connections, so a nil registry would nil-panic inside the
		// hook goroutine (where the error is swallowed) rather than here. Fail loudly.
		return nil, fmt.Errorf("%w: BackendRegistry is required", vmcp.ErrInvalidConfig)
	}

	if err := validateScopeServing(cfg); err != nil {
		return nil, err
	}
	serveCfg := buildServeConfig(cfg)

	// Build the SDK hooks up front so they can be passed to NewMCPServer, but
	// register their callbacks after srv is assembled below — the callbacks close
	// over srv (relocated from server.New, where the hooks object is co-located with
	// the mcp-go server for the same reason).
	hooks := &server.Hooks{}

	// The completion handler is a single global handler (unlike the per-session
	// tool/resource/prompt handlers), so it is wired here at construction. It closes
	// over the late-assigned srv — safe because WithCompletionHandler only stores the
	// handler; it is invoked at request time, always after srv is assigned below. This
	// mirrors the hooks' close-over-srv pattern. Setting the handler makes the shim
	// auto-advertise the completions capability at initialize.
	var srv *Server

	if cfg.CallBinding != nil && cfg.CallBinding.Record() == nil {
		return nil, fmt.Errorf("%w: CallBinding must be built by callbinding.New", vmcp.ErrInvalidConfig)
	}
	// Call binding's route and list lookups close over the late-assigned srv
	// like the completion handler below, and run only at request time.
	callBinding := newCallBinding(cfg.CallBinding, func(
		ctx context.Context, identity *auth.Identity, name string,
	) (string, error) {
		return srv.callBindingRoute(ctx, identity, name)
	}, func(
		ctx context.Context, identity *auth.Identity, method, server string,
	) ([]json.RawMessage, error) {
		return srv.callBindingListItems(ctx, identity, method, server)
	})
	warnCallBindingRecordPerReplica(cfg, callBinding.binding)

	completionHandler := func(ctx context.Context, req mcp.CompleteRequest) (*mcp.CompleteResult, error) {
		return srv.coreCompletionHandler(ctx, req)
	}

	// Resource subscribe/unsubscribe handlers, wired here alongside the completion
	// handler for the same close-over-late-srv reason. They accept the subscription
	// at ack level (enforce session binding, validate the URI is an advertised,
	// admitted resource) and return nil so go-sdk records it; vMCP does NOT forward
	// backend resources/updated notifications yet (see coreSubscribeHandler and the
	// architecture doc's subscription note).
	subscribeHandler := func(ctx context.Context, uri string) error {
		return srv.coreSubscribeHandler(ctx, "resources/subscribe", uri)
	}
	unsubscribeHandler := func(ctx context.Context, uri string) error {
		return srv.coreSubscribeHandler(ctx, "resources/unsubscribe", uri)
	}

	// Build the mcp-go server (mirrors server.New): tools, resources, and
	// prompts are registered dynamically, so capabilities start disabled —
	// except resources, which additionally advertise subscribe support so
	// spec-compliant clients issue resources/subscribe (the handlers above
	// answer it at ack level).
	//
	// tools.listChanged (#5748) and resources.listChanged/prompts.listChanged
	// (#5969) are now advertised: a persistent backend connection's
	// notifications/tools/list_changed, notifications/resources/list_changed,
	// or notifications/prompts/list_changed drives a per-kind session resync
	// (serve_list_changed.go) that replaces the SDK session's tool, resource
	// (+ resource-template), or prompt store via SetSessionTools/
	// SetSessionResources/SetSessionResourceTemplates/SetSessionPrompts, and
	// go-sdk auto-emits the corresponding list_changed notification to the
	// downstream client whenever that capability is on. WithPromptCapabilities
	// also fixes a spec-conformance defect: vMCP already served prompts per
	// session (SessionWithPrompts) but never declared the prompts capability at
	// initialize, violating MCP 2025-11-25's "Servers that support prompts MUST
	// declare the prompts capability during initialization".
	//
	// R1 (verified against toolhive-core / go-sdk): go-sdk's own
	// AddTool/RemoveTools (and the resource/prompt equivalents) call a shared
	// changeAndNotify that debounces (10ms) and then broadcasts the
	// notification to EVERY session currently connected to this *gosdk.Server
	// (mcpcompat/server/server.go's srv is one instance shared across all
	// sessions) — not just the session whose overlay changed. go-sdk's own
	// bind() adds a session to that broadcast list as soon as the transport
	// connects (Connect), before initialize/notifications initialized even
	// round-trip; go-sdk's shared.go itself documents this as a known upstream
	// gap ("potential spec violation... when the feature list changes before
	// the session ... is initialized"). Concretely: every session's
	// registration-time per-session AddTool/resource/prompt calls
	// (setSessionToolsDirect/setSessionResourcesDirect/
	// setSessionResourceTemplatesDirect/setSessionPromptsDirect) now cause a
	// list_changed broadcast to every OTHER already-connected session too, not
	// only the one just registered — this is inherent go-sdk behavior, not
	// something introduced by the #5748/#5969 resync sinks, and there is no
	// supported hook to scope or suppress it short of patching the vendored SDK
	// (out of scope here). It is accepted as a benign nuisance for all three
	// capability kinds: MCP clients treat list_changed as "you may want to
	// refetch," so an extra notification only costs an idempotent list
	// round-trip — it never changes what a given session's own list actually
	// returns (each session's advertised set still comes solely from its own
	// overlay). See docs/arch/10-virtual-mcp-architecture.md for the
	// propagation writeup.
	mcpServer := server.NewMCPServer(
		serveCfg.Name,
		serveCfg.Version,
		server.WithToolCapabilities(true),
		server.WithResourceCapabilities(true, true),
		server.WithPromptCapabilities(true),
		server.WithLogging(),
		server.WithHooks(hooks),
		server.WithCompletionHandler(completionHandler),
		server.WithSubscribeHandlers(subscribeHandler, unsubscribeHandler),
	)

	// Two-phase session-creation wiring (relocated from server.New). The pluggable
	// data storage holds serialisable session metadata (memory or Redis, reading
	// THV_SESSION_REDIS_PASSWORD); the vMCP session manager owns the live, node-local
	// MultiSessions; the transport session manager (built last, below) holds the
	// lightweight Streamable HTTP placeholders.
	sessionDataStorage, err := buildSessionDataStorage(ctx, serveCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create session data storage: %w", err)
	}
	// Close sessionDataStorage if Serve returns an error after this point so the
	// background cleanup goroutine does not leak (go-style: pair acquisition with
	// release).
	closeStorageOnErr := true
	defer func() {
		if closeStorageOnErr {
			_ = sessionDataStorage.Close()
		}
	}()

	// Assemble the server before the vMCP session manager so the manager's
	// background cache sweep can be handed srv.forgetSessionState: a session the
	// sweep reclaims (expired or terminated) is gone for good, so its health-resync
	// registration and tool→backend map are dropped right away instead of
	// waiting for the next health or list_changed trigger to prune them
	// (#5786, #6829). The method value binds srv before the sweep goroutine
	// starts; healthResync and sessionToolBackends each have their own lock,
	// so filling in the remaining fields below does not race with it.
	srv = &Server{
		config:             serveCfg,
		core:               v,
		mcpServer:          mcpServer,
		backendRegistry:    cfg.BackendRegistry,
		sessionDataStorage: sessionDataStorage,
		ready:              make(chan struct{}),
		statusReporter:     cfg.StatusReporter,
		callBinding:        callBinding,
	}

	sessMgrCfg, err := withSharedEmbeddings(serveCfg.SessionStorage, cfg.SessionManagerConfig)
	if err != nil {
		return nil, err
	}
	sessionCfg := serveCfg.ScopeChallenge.sessionManagerConfig(sessMgrCfg)
	vmcpSessMgr, optimizerCleanup, err := sessionmanager.New(
		sessionDataStorage, sessionCfg, cfg.BackendRegistry,
		sessionmanager.WithSweptSessionHook(srv.forgetSessionState),
	)
	if err != nil {
		return nil, err
	}
	srv.vmcpSessionMgr = vmcpSessMgr
	// Surface the resolved (telemetry-wrapped) optimizer factory so Serve-path
	// session registration builds a per-session optimizer over the core's tools.
	// Nil when the optimizer is disabled; the store/cleanup stay owned by the
	// session manager (optimizerCleanup, appended to shutdownFuncs below).
	srv.optimizerFactory = vmcpSessMgr.OptimizerFactory()

	// Built last — after the fallible calls above — because NewManager starts a cleanup
	// goroutine on construction (released only by Stop), so an early error return cannot
	// leak it (mirroring the closeStorageOnErr guard on the sibling sessionDataStorage).
	srv.sessionManager = transportsession.NewManager(serveCfg.SessionTTL, transportsession.NewStreamableSession)

	// Server-lifetime parent context for asynchronous tools/resources/prompts
	// list_changed resync work (#5748, #5969). Cancelling it on Stop aborts any
	// in-flight backend re-aggregation a late notification kicked off, so
	// nothing outlives the server. context.Background() is the parent (not the
	// Serve ctx, which may be request-scoped) so the resync lifetime is bounded
	// solely by Stop.
	resyncCtx, resyncCancel := context.WithCancel(context.Background())
	srv.resyncBaseCtx = resyncCtx
	srv.shutdownFuncs = append(srv.shutdownFuncs, func(context.Context) error {
		resyncCancel()
		return nil
	})

	if optimizerCleanup != nil {
		srv.shutdownFuncs = append(srv.shutdownFuncs, optimizerCleanup)
	}

	// Serve owns the injected core's lifecycle: release its backend connections
	// when the server stops. core.VMCP.Close is idempotent, so this is safe even
	// if Stop runs before Start.
	srv.shutdownFuncs = append(srv.shutdownFuncs, func(context.Context) error {
		return v.Close()
	})

	// Register the three SDK hooks against the assembled *Server (relocated from
	// server.New). They drive phase-2 of two-phase creation (OnRegisterSession) and
	// the cross-pod Redis re-hydration of per-session tools (OnBeforeListTools /
	// OnBeforeCallTool); the *Server receiver methods are unchanged.
	hooks.AddOnRegisterSession(func(hookCtx context.Context, session server.ClientSession) {
		srv.handleSessionRegistration(hookCtx, session)
	})
	hooks.AddBeforeListTools(func(hookCtx context.Context, _ any, _ *mcp.ListToolsRequest) {
		srv.lazyInjectSessionTools(hookCtx)
	})
	hooks.AddBeforeCallTool(func(hookCtx context.Context, _ any, _ *mcp.CallToolRequest) {
		srv.lazyInjectSessionTools(hookCtx)
	})

	// Backend-health-driven tools resync (#5786, serve_health_resync.go):
	// subscribe to the core-owned health monitor so passthrough sessions pick
	// up catalog changes (a backend recovering/failing, backends added/removed)
	// without reconnecting. The monitor debounces delivery and the listener
	// runs off the health-check path; the core stops the monitor — and with it
	// this callback — inside v.Close() during Stop. Nil when health monitoring
	// is disabled, in which case sessions keep today's snapshot-at-registration
	// behavior.
	if reporter := srv.backendHealth(); reporter != nil {
		reporter.OnChange(srv.resyncSessionsOnBackendHealthChange)
	}

	// Surface the capability gate's verdict once at startup: the blocker list is
	// derived from construction-time configuration and cannot change afterwards,
	// so this single line is the operator-visible record of why Modern-capable
	// clients of this instance negotiate down to Legacy (see modern_gate.go).
	if blocked := srv.modernDispatchBlockers(); len(blocked) > 0 {
		slog.Warn("MCP 2026-07-28 (Modern) dispatch disabled: enabled features require the session (Legacy) path",
			"features", blocked)
	}

	// Disarm the close-on-error guard: the Server is fully constructed.
	closeStorageOnErr = false
	return srv, nil
}

// buildServeConfig maps the transport-only ServerConfig onto the existing *Config the
// carried-forward (*Server) methods read from. It is a pure pass-through: transport
// defaults are resolved once at the composition root via WithDefaults, so the
// incoming ServerConfig is already resolved and buildServeConfig applies no defaulting of
// its own. Port 0 still means "OS-assigned".
//
// Several Config fields are deliberately NOT mapped at this phase (see
// TestBuildServeConfigMapsSharedFields, which guards this list against drift):
//   - AuthzMiddleware: intentionally left nil on the Serve path. The shared
//     (*Server).Handler omits both the authz and annotation-enrichment blocks when
//     AuthzMiddleware is nil; authorization moves to the core admission seam (#5438).
//     The inert blocks stay in the shared Handler until Phase 3 (#5445) removes them.
//   - HealthMonitorConfig: the backend health monitor is owned by the core (built from the
//     composition root's server.Config.HealthMonitorConfig in core.New, stopped in
//     core.Close), so the Serve-path Server never needs the monitor or its config.
//   - StatusReporter: Serve assigns ServerConfig.StatusReporter to the Server field
//     directly; nothing reads Config.StatusReporter on the Serve path, so mapping it here
//     would be dead.
//   - Aggregator, Authz, ConnectAnswerer: core collaborators and options, fed to core.New
//     through deriveCoreConfig, not the transport.
//   - SessionFactory, OptimizerFactory, OptimizerConfig: the vMCP session manager is
//     built directly in Serve from ServerConfig.SessionManagerConfig (a pre-built
//     *sessionmanager.FactoryConfig that carries the session factory and optimizer
//     wiring), not via Config→New, so these Config fields are unused on the Serve path.
func buildServeConfig(cfg *ServerConfig) *Config {
	return &Config{
		ScopeAuthorization:      cfg.ScopeAuthorization.DeepCopy(),
		ScopeChallenge:          cfg.ScopeChallenge.clone(),
		Name:                    cfg.Name,
		Version:                 cfg.Version,
		GroupRef:                cfg.GroupRef,
		Host:                    cfg.Host,
		Port:                    cfg.Port,
		EndpointPath:            cfg.EndpointPath,
		SessionTTL:              cfg.SessionTTL,
		HeartbeatInterval:       cfg.HeartbeatInterval,
		AuthMiddleware:          cfg.AuthMiddleware,
		AuthInfoHandler:         cfg.AuthInfoHandler,
		PassthroughHeaders:      cfg.PassthroughHeaders,
		Instructions:            cfg.Instructions,
		AuthServer:              cfg.AuthServer,
		TelemetryProvider:       cfg.TelemetryProvider,
		UsageMetricsMiddleware:  cfg.UsageMetricsMiddleware,
		AuditConfig:             cfg.AuditConfig,
		AuditSubjectEnricher:    cfg.AuditSubjectEnricher,
		AuditLogger:             cfg.AuditLogger,
		AuditActorResolver:      cfg.AuditActorResolver,
		AuditRefusalLimiter:     cfg.AuditRefusalLimiter,
		StatusReportingInterval: cfg.StatusReportingInterval,
		Watcher:                 cfg.Watcher,
		SessionStorage:          cfg.SessionStorage,
	}
}

// warnCallBindingRecordPerReplica warns once at startup when sessions are
// shared between replicas but call binding keeps its single-use record in
// memory: a call-bound token can then start one call on each replica.
func warnCallBindingRecordPerReplica(cfg *ServerConfig, binding *callbinding.Binding) {
	if binding.RecordShared() || cfg.SessionStorage == nil || cfg.SessionStorage.Provider != "redis" {
		return
	}
	slog.Warn("call binding: sessions are stored in Redis, but the single-use record of call-bound " +
		"access tokens is in memory, so a call-bound token can start one call on each replica; " +
		"set CallBinding.Record to a shared record to refuse the replay across replicas")
}
