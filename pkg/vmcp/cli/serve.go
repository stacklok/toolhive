// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package cli provides the business logic for the vMCP serve and validate
// commands. It is designed to be imported by both the standalone vmcp binary
// (cmd/vmcp/app) and the thv vmcp subcommand (cmd/thv/app), keeping all
// server-initialization logic in one importable place.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"go.opentelemetry.io/otel/trace"
	"go.yaml.in/yaml/v3"
	"k8s.io/client-go/rest"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth/obo"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	authserverconfig "github.com/stacklok/toolhive/pkg/authserver"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	_ "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore" // registers Redis auth server storage
	"github.com/stacklok/toolhive/pkg/container"
	_ "github.com/stacklok/toolhive/pkg/container/builtin" // registers runtimes
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/diagnostics"
	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/migration"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/versions"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	authfactory "github.com/stacklok/toolhive/pkg/vmcp/auth/factory"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	vmcpclient "github.com/stacklok/toolhive/pkg/vmcp/client"
	"github.com/stacklok/toolhive/pkg/vmcp/codemode"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/discovery"
	_ "github.com/stacklok/toolhive/pkg/vmcp/discovery/environment" // registers runtime workload discovery
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	"github.com/stacklok/toolhive/pkg/vmcp/k8s"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	_ "github.com/stacklok/toolhive/pkg/vmcp/optimizer/sqlitestore" // registers the optimizer tool store
	ratelimitfactory "github.com/stacklok/toolhive/pkg/vmcp/ratelimit/factory"
	vmcprouter "github.com/stacklok/toolhive/pkg/vmcp/router"
	vmcpserver "github.com/stacklok/toolhive/pkg/vmcp/server"
	_ "github.com/stacklok/toolhive/pkg/vmcp/server/redisstorage" // registers Redis session storage
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
	"github.com/stacklok/toolhive/pkg/vmcp/session/optimizerdec"
	vmcpstatus "github.com/stacklok/toolhive/pkg/vmcp/status"
)

// ServeConfig holds all parameters needed to start the vMCP server.
// Populated by the caller from Cobra flag values or equivalent.
// At least one of ConfigPath or GroupRef must be non-empty; ConfigPath takes
// precedence when both are provided.
type ServeConfig struct {
	// ConfigPath is the path to the vMCP YAML configuration file.
	// When set, takes precedence over GroupRef.
	ConfigPath string
	// GroupRef is a ToolHive group name used for zero-config quick mode when
	// ConfigPath is empty. A minimal in-memory config is generated from this value.
	GroupRef string
	// Host is the address the server binds to (e.g. "127.0.0.1").
	Host string
	// Port is the TCP port the server listens on.
	Port int
	// EnableAudit enables audit logging with default configuration when
	// the loaded config does not already define an audit section.
	EnableAudit bool

	// SessionTTL is the inactivity timeout for vMCP sessions.
	// Zero uses the server default (30m). Negative values fail validation.
	SessionTTL time.Duration

	// Optimizer tier selection (Phase 4 — flag-driven).
	// EnableOptimizer enables Tier 1 FTS5 keyword search (find_tool / call_tool).
	EnableOptimizer bool
	// EnableEmbedding enables Tier 2 TEI semantic search; implies EnableOptimizer.
	EnableEmbedding bool
	// EmbeddingModel is the HuggingFace model name for the managed TEI container.
	// Defaults to "BAAI/bge-small-en-v1.5" when empty.
	EmbeddingModel string
	// EmbeddingImage is the TEI container image.
	// Defaults to the CPU TEI image when empty.
	EmbeddingImage string
}

// validateQuickModeHost returns an error when the config represents quick mode
// (GroupRef set, ConfigPath empty) and Host is not a loopback address. Quick
// mode always uses anonymous auth, so binding to a non-loopback interface would
// expose an unauthenticated server on the network. Empty host is treated as the
// default loopback address; "localhost" is accepted as a known loopback name.
func (c ServeConfig) validateQuickModeHost() error {
	if c.ConfigPath != "" || c.GroupRef == "" {
		return nil
	}
	h := c.Host
	if h == "" {
		h = "127.0.0.1"
	}
	if h == "localhost" {
		return nil
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("quick mode (--group) only supports loopback bind addresses (e.g. 127.0.0.1); got %q", c.Host)
	}
	return nil
}

// Serve loads configuration, initializes all subsystems, and starts the vMCP
// server. It blocks until the context is cancelled or the server stops.
//
//nolint:gocyclo // Complexity from server initialization sequence is acceptable here.
func Serve(ctx context.Context, cfg ServeConfig) error {
	if err := cfg.validateQuickModeHost(); err != nil {
		return err
	}
	if cfg.SessionTTL < 0 {
		return fmt.Errorf("session-ttl must be non-negative, got %s", cfg.SessionTTL)
	}

	// Load and validate configuration — file path takes precedence over group quick mode.
	vmcpCfg, err := loadAndValidateConfig(cfg)
	if err != nil {
		return err
	}
	scopePolicy, scopeChallenge := scopeServerConfig(vmcpCfg)

	// Apply --enable-audit flag when the config has no audit section.
	if cfg.EnableAudit && vmcpCfg.Audit == nil {
		vmcpCfg.Audit = audit.DefaultConfig()
		vmcpCfg.Audit.Component = "vmcp-server"
		slog.Info("audit logging enabled with default configuration")
	}

	// Load auth server config from sibling file if present.
	// Skip in quick mode (no config file) — there is no sibling directory to search.
	var authServerRC *authserverconfig.RunConfig
	if cfg.ConfigPath != "" {
		authServerRC, err = loadAuthServerConfig(cfg.ConfigPath)
		if err != nil {
			return err
		}
	}
	if err := config.ValidateAuthServerTokenHeader(vmcpCfg, authServerRC); err != nil {
		return err
	}

	// Auto-populate SubjectProviderName on backend auth strategies that
	// omitted it when an embedded auth server is active.
	if err := config.InjectSubjectProviderNames(vmcpCfg, authServerRC); err != nil {
		return fmt.Errorf("failed to default outgoing auth subject provider names: %w", err)
	}

	// Construct the embedded authorization server if configured, and start its
	// TLS listener when the auth server config enables one.
	var embeddedAuthServer *authserverrunner.EmbeddedAuthServer
	if authServerRC != nil {
		if err := validateAuthServerListenerPorts(cfg.Port, vmcpCfg.Telemetry, authServerRC); err != nil {
			return err
		}
		var authServerAuditor *audit.AuthServerAuditor
		embeddedAuthServer, authServerAuditor, err = newEmbeddedAuthServer(
			ctx, authServerRC, authServerListenerHost(cfg.Host), vmcpCfg.Audit)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := embeddedAuthServer.Close(); closeErr != nil {
				slog.Error(fmt.Sprintf("failed to close embedded auth server: %v", closeErr))
			}
			if closeErr := authServerAuditor.Close(); closeErr != nil {
				slog.Error(fmt.Sprintf("failed to close embedded auth server auditor: %v", closeErr))
			}
		}()
		if err := embeddedAuthServer.Start(); err != nil {
			return fmt.Errorf("failed to start auth server TLS listener: %w", err)
		}
		slog.Info("embedded authorization server initialized")
	}

	// Discover backends and create client.
	backends, unregistered, backendClient, outgoingRegistry, oboAuditCloser, err := discoverBackends(ctx, vmcpCfg)
	if err != nil {
		return err
	}
	if oboAuditCloser != nil {
		defer func() {
			if closeErr := oboAuditCloser.Close(); closeErr != nil {
				slog.Error(fmt.Sprintf("failed to close the OBO audit log: %v", closeErr))
			}
		}()
	}

	// Create conflict resolver based on configuration.
	conflictResolver, err := aggregator.NewConflictResolver(vmcpCfg.Aggregation)
	if err != nil {
		return fmt.Errorf("failed to create conflict resolver: %w", err)
	}

	// If telemetry is configured, create the provider early so aggregator can use it.
	var telemetryProvider *telemetry.Provider
	if vmcpCfg.Telemetry != nil {
		telemetryProvider, err = telemetry.NewProvider(ctx, *vmcpCfg.Telemetry)
		if err != nil {
			return fmt.Errorf("failed to create telemetry provider: %w", err)
		}
		defer func() {
			if shutdownErr := telemetryProvider.Shutdown(ctx); shutdownErr != nil {
				slog.Error(fmt.Sprintf("failed to shutdown telemetry provider: %v", shutdownErr))
			}
		}()
	}

	// Create aggregator with tracer provider (nil if telemetry not configured).
	var tracerProvider trace.TracerProvider
	if telemetryProvider != nil {
		tracerProvider = telemetryProvider.TracerProvider()
	}
	agg := aggregator.NewDefaultAggregator(backendClient, conflictResolver, vmcpCfg.Aggregation, tracerProvider)

	// DynamicRegistry tracks backends for dynamic discovery in Kubernetes mode.
	dynamicRegistry := vmcp.NewDynamicRegistry(backends)
	for _, id := range unregistered {
		if err := dynamicRegistry.Reserve(id); err != nil {
			return fmt.Errorf("failed to reserve group member %q: %w", id, err)
		}
	}
	backendRegistry := vmcp.BackendRegistry(dynamicRegistry)
	slog.Info("dynamic backend registry enabled for Kubernetes environment")

	// Backend watcher for dynamic backend discovery.
	var backendWatcher *k8s.BackendWatcher

	// If outgoingAuth.source is "discovered", start K8s backend watcher.
	if vmcpCfg.OutgoingAuth != nil && vmcpCfg.OutgoingAuth.Source == "discovered" {
		slog.Info("detected dynamic backend discovery mode (outgoingAuth.source: discovered)")

		restConfig, err := rest.InClusterConfig()
		if err != nil {
			return fmt.Errorf("failed to get in-cluster config: %w", err)
		}

		namespace := os.Getenv("VMCP_NAMESPACE")
		if namespace == "" {
			return fmt.Errorf("VMCP_NAMESPACE environment variable not set")
		}

		backendWatcher, err = k8s.NewBackendWatcher(restConfig, namespace, vmcpCfg.Group, dynamicRegistry, vmcpCfg.OutgoingAuth)
		if err != nil {
			return fmt.Errorf("failed to create backend watcher: %w", err)
		}

		go func() {
			slog.Info("starting Kubernetes backend watcher in background")
			if err := backendWatcher.Start(ctx); err != nil {
				slog.Error(fmt.Sprintf("Backend watcher stopped with error: %v", err))
			}
		}()

		slog.Info("kubernetes backend watcher started for dynamic backend discovery")
	}

	// Workflow validation in core.New needs a non-nil Router, but the core routes per-call
	// via NewSessionRouter and validation does not route — so an empty session router suffices.
	rtr := vmcprouter.NewSessionRouter(&vmcp.RoutingTable{})

	slog.Info(fmt.Sprintf("Setting up incoming authentication (type: %s)", vmcpCfg.IncomingAuth.Type))

	if vmcpCfg.IncomingAuth.Type == config.IncomingAuthTypeAnonymous {
		slog.Warn(
			"vMCP is configured with anonymous incoming auth; all anonymous sessions share a single sentinel binding, "+
				"so possession of a session ID is sufficient to act as that session from any source. "+
				"Anonymous mode is intended for development only.",
			"incoming_auth_type", config.IncomingAuthTypeAnonymous,
		)
	}

	// Configure health monitoring if enabled.
	var healthMonitorConfig *health.MonitorConfig
	if vmcpCfg.Operational != nil &&
		vmcpCfg.Operational.FailureHandling != nil &&
		vmcpCfg.Operational.FailureHandling.HealthCheckInterval > 0 {

		checkInterval := time.Duration(vmcpCfg.Operational.FailureHandling.HealthCheckInterval)
		if vmcpCfg.Operational.FailureHandling.UnhealthyThreshold < 1 {
			return fmt.Errorf("invalid health check configuration: unhealthy threshold must be >= 1, got %d",
				vmcpCfg.Operational.FailureHandling.UnhealthyThreshold)
		}

		defaults := health.DefaultConfig()

		healthCheckTimeout := defaults.Timeout
		if vmcpCfg.Operational.FailureHandling.HealthCheckTimeout > 0 {
			healthCheckTimeout = time.Duration(vmcpCfg.Operational.FailureHandling.HealthCheckTimeout)
		}

		healthMonitorConfig = &health.MonitorConfig{
			CheckInterval:      checkInterval,
			UnhealthyThreshold: vmcpCfg.Operational.FailureHandling.UnhealthyThreshold,
			Timeout:            healthCheckTimeout,
			DegradedThreshold:  defaults.DegradedThreshold,
		}

		if vmcpCfg.Operational.FailureHandling.CircuitBreaker != nil {
			cbConfig := vmcpCfg.Operational.FailureHandling.CircuitBreaker
			healthMonitorConfig.CircuitBreaker = &health.CircuitBreakerConfig{
				Enabled:          cbConfig.Enabled,
				FailureThreshold: cbConfig.FailureThreshold,
				Timeout:          time.Duration(cbConfig.Timeout),
			}
			if cbConfig.Enabled {
				slog.Info(fmt.Sprintf("Circuit breaker enabled (threshold: %d failures, timeout: %v)",
					cbConfig.FailureThreshold, time.Duration(cbConfig.Timeout)))
			}
		}

		slog.Info("health monitoring configured from operational settings")
	}

	// Create status reporter.
	statusReporter, err := vmcpstatus.NewReporter()
	if err != nil {
		return fmt.Errorf("failed to create status reporter: %w", err)
	}

	// Optimizer wiring — Phase 4: flag-driven Tier 1 (FTS5) and Tier 2 (TEI).
	// Build the embedding manager only when Tier 2 is requested, to avoid
	// unnecessary Docker / Kubernetes API calls for Tier 0 and Tier 1.
	var embMgr embeddingManager
	if cfg.EnableEmbedding {
		model := cfg.EmbeddingModel
		if model == "" {
			model = DefaultEmbeddingModel
		}
		image := cfg.EmbeddingImage
		if image == "" {
			image = DefaultEmbeddingImage
		}
		m, err := NewEmbeddingServiceManager(container.NewFactory(), EmbeddingServiceManagerConfig{
			Model: model,
			Image: image,
		})
		if err != nil {
			return fmt.Errorf("failed to create embedding service manager: %w", err)
		}
		embMgr = m
	}
	teiCleanup, err := injectOptimizerConfig(ctx, cfg, vmcpCfg, embMgr)
	if err != nil {
		return err
	}
	if teiCleanup != nil {
		defer teiCleanup()
	}

	optCfg, err := optimizer.GetAndValidateConfig(vmcpCfg.Optimizer)
	if err != nil {
		return fmt.Errorf("failed to validate optimizer config: %w", err)
	}

	envReader := &env.OSReader{}
	if hmacSecret := envReader.Getenv("VMCP_SESSION_HMAC_SECRET"); hmacSecret != "" {
		slog.Debug("VMCP_SESSION_HMAC_SECRET is set but no longer used after #5306; ignoring",
			"env_var", "VMCP_SESSION_HMAC_SECRET")
	}
	// The factory never aggregates — the core is the single source of capability
	// aggregation (agg feeds it via Config.Aggregator below).
	sessionFactory := vmcpsession.NewSessionFactory(
		outgoingRegistry,
		sessionFactoryOptions(vmcpCfg, backendClient)...,
	)

	// When the optimizer is enabled, its meta-tools are pass-through tools.
	// Authz uses this for optimizer-aware authorization/filtering.
	var passThroughTools map[string]struct{}
	if optCfg != nil {
		passThroughTools = map[string]struct{}{
			optimizerdec.FindToolName: {},
			optimizerdec.CallToolName: {},
		}
	}

	// Extract dependencies from the embedded auth server.
	var upstreamReader upstreamtoken.TokenReader
	var keyProvider keys.PublicKeyProvider
	var embeddedAuthServerIssuer string
	if embeddedAuthServer != nil {
		stor := embeddedAuthServer.IDPTokenStorage()
		refresher := embeddedAuthServer.UpstreamTokenRefresher()
		upstreamReader = upstreamtoken.NewInProcessService(stor, refresher)
		keyProvider = embeddedAuthServer.KeyProvider()
		embeddedAuthServerIssuer = authServerRC.Issuer
	}

	// One call binding is shared by the token validator and the server, so
	// the server answers a refused call-bound token with the same challenge
	// parameters as the validator. The vmcp command sets no
	// ExpiredTokenAdmission list, so exp stays strict: admission after exp is
	// an option for Go embedders only.
	callBinding, err := callbinding.New(callbinding.Config{
		Challenge: authfactory.IncomingBearerChallenge(vmcpCfg.IncomingAuth),
	})
	if err != nil {
		return err
	}

	authMiddleware, authzMiddleware, authInfoHandler, err :=
		authfactory.NewIncomingAuthMiddleware(ctx, vmcpCfg.IncomingAuth, vmcpCfg.Name, passThroughTools,
			upstreamReader, keyProvider, embeddedAuthServerIssuer, authfactory.WithCallBinding(callBinding))
	if err != nil {
		return fmt.Errorf("failed to create authentication middleware: %w", err)
	}

	// Build the authorizer-agnostic authz config the core admission seam consumes. It is
	// the same config the HTTP authz middleware above is built from; server.New routes
	// through Serve, which ignores the (vestigial) AuthzMiddleware and enforces authz in
	// the core from this config instead. Nil when no Cedar policies are configured
	// (allow-all parity).
	authzConfig, err := authfactory.BuildAuthzConfig(vmcpCfg.IncomingAuth.Authz)
	if err != nil {
		return fmt.Errorf("failed to build authorization config: %w", err)
	}

	slog.Info(fmt.Sprintf("Incoming authentication configured: %s", vmcpCfg.IncomingAuth.Type))

	namespace := vmcpNamespace()
	rateLimiter, rateLimitCleanup, err := ratelimitfactory.NewLimiter(ctx, ratelimitfactory.Config{
		Namespace:      namespace,
		ServerName:     vmcpCfg.Name,
		RateLimiting:   vmcpCfg.RateLimiting,
		SessionStorage: vmcpCfg.SessionStorage,
	})
	if err != nil {
		return fmt.Errorf("failed to create rate limiter: %w", err)
	}
	if rateLimitCleanup != nil {
		defer func() {
			if closeErr := rateLimitCleanup(context.Background()); closeErr != nil {
				slog.Error(fmt.Sprintf("failed to close rate limiter: %v", closeErr))
			}
		}()
	}

	// Anonymous usage metrics; nil when disabled. The aggregator is wrapped so the
	// reported tool count follows each aggregation.
	usage := startUsageMetrics(backendRegistry, usageFacts{
		authMode: vmcpAuthMode(vmcpCfg.IncomingAuth, embeddedAuthServer != nil),
		authz:    authzConfig != nil,
		features: vmcpFeatures(optCfg != nil, vmcpCfg.CodeMode, len(vmcpCfg.CompositeTools), vmcpCfg.OutgoingAuth),
	})
	var usageMiddleware func(http.Handler) http.Handler
	codeModeCfg := codemode.FromConfig(vmcpCfg.CodeMode)
	if usage != nil {
		defer usage.shutdown()
		agg = usage.observe(agg)
		usageMiddleware = usage.middleware(optCfg != nil)
		codeModeCfg = usage.codeModeConfig(codeModeCfg)
	}

	// Resolve transport defaults once here at the composition root: the
	// vMCP config edge is the single place flags/CRD/YAML become a fully-resolved
	// Config, so server.New, Serve, and the derive* helpers downstream are pure
	// pass-through. WithDefaults fills any unset Host/EndpointPath/SessionTTL/Name/
	// Version (EndpointPath in particular is never set by the CLI).
	serverCfg := vmcpserver.WithDefaults(&vmcpserver.Config{
		Name:                    vmcpCfg.Name,
		Version:                 versions.Version,
		GroupRef:                vmcpCfg.Group,
		Host:                    cfg.Host,
		Port:                    cfg.Port,
		SessionTTL:              cfg.SessionTTL,
		AuthMiddleware:          authMiddleware,
		AuthzMiddleware:         authzMiddleware,
		AuthInfoHandler:         authInfoHandler,
		ScopeAuthorization:      scopePolicy,
		ScopeChallenge:          scopeChallenge,
		PassthroughHeaders:      vmcpCfg.PassthroughHeaders,
		Instructions:            vmcpCfg.Instructions,
		RateLimiter:             rateLimiter,
		AuthServer:              embeddedAuthServer,
		TelemetryProvider:       telemetryProvider,
		UsageMetricsMiddleware:  usageMiddleware,
		AuditConfig:             vmcpCfg.Audit,
		HealthMonitorConfig:     healthMonitorConfig,
		StatusReportingInterval: getStatusReportingInterval(vmcpCfg),
		Watcher:                 nil, // set below if backendWatcher is non-nil
		StatusReporter:          statusReporter,
		OptimizerConfig:         optCfg,
		CodeModeConfig:          codeModeCfg,
		SessionFactory:          sessionFactory,
		SessionStorage:          vmcpCfg.SessionStorage,
		CallBinding:             callBinding,
		// Core collaborators: server.New routes through core.New + Serve, so the core
		// is the single aggregator and authorizer. The aggregator is the same instance
		// that backs discovery; Authz feeds the core admission seam (nil = allow-all).
		Aggregator: agg,
		Authz:      authzConfig,
	})

	// Assign Watcher only when backendWatcher is non-nil. A typed nil
	// *k8s.BackendWatcher assigned to the Watcher interface produces a
	// non-nil interface value, which panics on the first /readyz probe.
	if backendWatcher != nil {
		serverCfg.Watcher = backendWatcher
	}

	// Convert composite tool configurations to workflow definitions.
	workflowDefs, err := vmcpserver.ConvertConfigToWorkflowDefinitions(vmcpCfg.CompositeTools)
	if err != nil {
		return fmt.Errorf("failed to convert composite tool definitions: %w", err)
	}
	if len(workflowDefs) > 0 {
		slog.Info(fmt.Sprintf("Loaded %d composite tool workflow definitions", len(workflowDefs)))
	}

	// Create server with the backend registry and workflow definitions.
	srv, err := vmcpserver.New(ctx, serverCfg, rtr, backendClient, backendRegistry, workflowDefs)
	if err != nil {
		return fmt.Errorf("failed to create Virtual MCP Server: %w", err)
	}

	slog.Info(fmt.Sprintf("Starting Virtual MCP Server at %s", srv.Address()))
	return srv.Start(ctx)
}

// scopeServerConfig copies scope settings from the validated effective configuration.
func scopeServerConfig(vmcpCfg *config.Config) (
	*vmcp.ScopeAuthorizationConfig, *vmcpserver.ScopeChallengeConfig,
) {
	if vmcpCfg == nil || vmcpCfg.IncomingAuth == nil || vmcpCfg.IncomingAuth.ScopeAuthorization == nil {
		return nil, nil
	}
	policy := vmcpCfg.IncomingAuth.ScopeAuthorization
	return policy.ScopeAuthorizationConfig.DeepCopy(), &vmcpserver.ScopeChallengeConfig{
		ResourceURL:       vmcpCfg.IncomingAuth.OIDC.Resource,
		ResponseMode:      policy.ResponseMode,
		ToolResultClients: slices.Clone(policy.ToolResultClients),
	}
}

// embeddingManager is the minimal interface over *EmbeddingServiceManager needed
// by the Serve lifecycle. Defined here to allow stub injection in unit tests;
// production code passes a *EmbeddingServiceManager.
type embeddingManager interface {
	Start(ctx context.Context) (string, error)
	Stop(ctx context.Context) error
}

// injectOptimizerConfig starts TEI when EnableEmbedding is true, using optimizer
// configuration already resolved by loadAndValidateConfig. It returns cleanup
// only when TEI starts; callers must defer it. mgr must be non-nil when
// cfg.EnableEmbedding is true.
func injectOptimizerConfig(ctx context.Context, cfg ServeConfig, vmcpCfg *config.Config, mgr embeddingManager) (func(), error) {
	if !cfg.EnableEmbedding {
		return nil, nil
	}
	if mgr == nil {
		return nil, fmt.Errorf("embedding manager must not be nil when EnableEmbedding is true")
	}
	teiURL, err := mgr.Start(ctx)
	if err != nil {
		// Best-effort cleanup: a Start failure can still leave a partial
		// container behind (created but health poll timed out, etc.).
		_ = mgr.Stop(context.Background())
		return nil, fmt.Errorf("failed to start TEI embedding service: %w", err)
	}
	vmcpCfg.Optimizer.EmbeddingService = teiURL
	return func() { _ = mgr.Stop(context.Background()) }, nil
}

// getStatusReportingInterval extracts the status reporting interval from config.
// Returns 0 if not configured, which uses the default interval.
func getStatusReportingInterval(cfg *config.Config) time.Duration {
	if cfg.Operational != nil &&
		cfg.Operational.FailureHandling != nil &&
		cfg.Operational.FailureHandling.StatusReportingInterval > 0 {
		return time.Duration(cfg.Operational.FailureHandling.StatusReportingInterval)
	}
	return 0
}

// backendRequestTimeoutResolver resolves the documented operational timeout
// for a backend workload. Configuration loaded from YAML has defaults applied
// and is immutable after startup; the defensive fallback also supports quick
// mode and direct embedders that omit Operational.
func backendRequestTimeoutResolver(cfg *config.Config) func(workloadID string) time.Duration {
	timeouts := config.DefaultOperationalConfig().Timeouts
	if cfg != nil && cfg.Operational != nil && cfg.Operational.Timeouts != nil {
		timeouts = cfg.Operational.Timeouts
	}

	return func(workloadID string) time.Duration {
		if timeout, ok := timeouts.PerWorkload[workloadID]; ok && timeout > 0 {
			return time.Duration(timeout)
		}
		return time.Duration(timeouts.Default)
	}
}

// sessionFactoryOptions builds the session factory options implied by cfg and
// the backend client. Split out of Serve so the config-driven choices are
// unit-testable without standing up a whole server.
func sessionFactoryOptions(
	cfg *config.Config,
	backendClient vmcp.BackendClient,
) []vmcpsession.MultiSessionFactoryOption {
	var opts []vmcpsession.MultiSessionFactoryOption
	if revisions, ok := backendClient.(vmcp.RevisionReporter); ok {
		opts = append(opts, vmcpsession.WithRevisionLookup(revisions.CachedRevision))
	}
	opts = append(opts, vmcpsession.WithRequestTimeoutResolver(backendRequestTimeoutResolver(cfg)))
	if backendInit := backendInitTimeout(cfg); backendInit > 0 {
		opts = append(opts, vmcpsession.WithBackendInitTimeout(backendInit))
	}
	if sessionInit := sessionInitTimeout(cfg); sessionInit > 0 {
		opts = append(opts, vmcpsession.WithSessionInitTimeout(sessionInit))
	}
	if filter := listChangedFilter(cfg); filter != nil {
		opts = append(opts, vmcpsession.WithListChangedFilter(filter))
	}
	return opts
}

// backendInitTimeout returns the configured per-backend init cap, or 0 when unset
// so the factory keeps its own default. Mirrors backendRequestTimeoutResolver's
// nil-safety; there is no per-workload form because the cap exists to bound the
// whole session handshake, which is only as fast as its slowest backend.
func backendInitTimeout(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.Operational == nil || cfg.Operational.Timeouts == nil {
		return 0
	}
	return time.Duration(cfg.Operational.Timeouts.BackendInit)
}

// sessionInitTimeout returns the configured cap on the whole session-init
// backend fan-out, or 0 when unset so the factory applies no overall deadline.
// Mirrors backendInitTimeout's nil-safety.
func sessionInitTimeout(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.Operational == nil || cfg.Operational.Timeouts == nil {
		return 0
	}
	return time.Duration(cfg.Operational.Timeouts.SessionInit)
}

// listChangedFilter builds the per-backend list_changed predicate from cfg, or
// returns nil when the config asks for the default (subscribe to everything) so
// the factory keeps its own behaviour.
func listChangedFilter(cfg *config.Config) func(workloadID string) bool {
	if cfg == nil || cfg.Operational == nil || cfg.Operational.ListChanged == nil {
		return nil
	}
	lc := cfg.Operational.ListChanged
	if lc.Enabled != nil && !*lc.Enabled {
		return func(string) bool { return false }
	}
	if len(lc.DisabledWorkloads) == 0 {
		return nil
	}
	disabled := make(map[string]struct{}, len(lc.DisabledWorkloads))
	for _, id := range lc.DisabledWorkloads {
		disabled[id] = struct{}{}
	}
	return func(workloadID string) bool {
		_, off := disabled[workloadID]
		return !off
	}
}

// loadAndValidateConfig resolves flag-implied features before validating the
// effective configuration, without starting any dependent services.
func loadAndValidateConfig(flags ServeConfig) (*config.Config, error) {
	cfg, err := func() (*config.Config, error) {
		switch {
		case flags.ConfigPath != "":
			return config.NewYAMLLoader(flags.ConfigPath, &env.OSReader{}).Load()
		case flags.GroupRef != "":
			return generateQuickModeConfig(flags.GroupRef)
		default:
			return nil, fmt.Errorf("either --config or --group must be specified")
		}
	}()
	if err != nil {
		return nil, fmt.Errorf("configuration loading failed: %w", err)
	}
	if (flags.EnableOptimizer || flags.EnableEmbedding) && cfg.Optimizer == nil {
		cfg.Optimizer = &config.OptimizerConfig{}
	}

	validator := config.NewValidator()
	if err := validator.Validate(cfg); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	slog.Debug("configuration loaded and validated successfully", "path", flags.ConfigPath, "name", cfg.Name, "group", cfg.Group)

	return cfg, nil
}

// generateQuickModeConfig constructs a minimal in-memory config for zero-config
// quick mode (thv vmcp serve --group <name>). It sets groupRef from groupRef,
// incomingAuth to anonymous, and outgoingAuth.source to "inline" so no
// Kubernetes API access is required. loadAndValidateConfig validates it after
// resolving flag-implied features; an empty groupRef is rejected here.
func generateQuickModeConfig(groupRef string) (*config.Config, error) {
	if groupRef == "" {
		return nil, fmt.Errorf("--group must not be empty")
	}
	cfg := &config.Config{
		Name:  groupRef,
		Group: groupRef,
		IncomingAuth: &config.IncomingAuthConfig{
			Type: config.IncomingAuthTypeAnonymous,
		},
		OutgoingAuth: &config.OutgoingAuthConfig{
			Source: "inline",
		},
		Aggregation: &config.AggregationConfig{
			ConflictResolution: vmcp.ConflictStrategyPrefix,
			ConflictResolutionConfig: &config.ConflictResolutionConfig{
				PrefixFormat: "{workload}_",
			},
		},
	}
	return cfg, nil
}

func vmcpNamespace() string {
	namespace := os.Getenv("VMCP_NAMESPACE")
	if namespace == "" {
		return "local"
	}
	return namespace
}

// authServerListenerHost returns the host the embedded auth server's TLS
// listener binds: the same host as the MCP listener, resolved through
// vmcpserver.WithDefaults so the two cannot drift apart.
func authServerListenerHost(host string) string {
	return vmcpserver.WithDefaults(&vmcpserver.Config{Host: host}).Host
}

// newEmbeddedAuthServer builds the embedded authorization server from rc,
// with its TLS listener on listenerHost. When auditConfig is set, the server
// writes its audit events through an auth server auditor built from it, so
// they reach the same log as the vMCP's MCP events; the auditor is returned
// so the caller can close it after the server. It is nil when audit is off.
func newEmbeddedAuthServer(
	ctx context.Context, rc *authserverconfig.RunConfig, listenerHost string, auditConfig *audit.Config,
) (*authserverrunner.EmbeddedAuthServer, *audit.AuthServerAuditor, error) {
	var auditor *audit.AuthServerAuditor
	if auditConfig != nil {
		var err error
		auditor, err = audit.NewAuthServerAuditor(auditConfig)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create embedded auth server auditor: %w", err)
		}
	}
	opts := []authserverrunner.EmbeddedAuthServerOption{authserverrunner.WithListenerHost(listenerHost)}
	// Passed only when set: a nil *AuthServerAuditor in the auditor interface
	// would not compare equal to nil.
	if auditor != nil {
		opts = append(opts, authserverrunner.WithAuditor(auditor))
	}
	server, err := authserverrunner.NewEmbeddedAuthServer(ctx, rc, opts...)
	if err != nil {
		if closeErr := auditor.Close(); closeErr != nil {
			slog.Warn("failed to close embedded auth server auditor", "error", closeErr)
		}
		return nil, nil, fmt.Errorf("failed to create embedded auth server: %w", err)
	}
	return server, auditor, nil
}

// validateAuthServerListenerPorts rejects a vMCP or diagnostics port that
// collides with the embedded auth server's fixed TLS listener port. The port
// is part of the issuer URL, so a clash is an error rather than a reason to
// pick another port.
// Keep in sync with Runner.startEmbeddedAuthServerListener in pkg/runner.
func validateAuthServerListenerPorts(
	port int, telemetryCfg *telemetry.Config, authServerRC *authserverconfig.RunConfig,
) error {
	if authServerRC == nil || authServerRC.TLSListener == nil {
		return nil
	}
	if port == authserverrunner.TLSListenerPort {
		return fmt.Errorf("vMCP port %d conflicts with the auth server TLS listener port", port)
	}
	if telemetryCfg != nil && telemetryCfg.EnablePrometheusMetricsPath &&
		diagnostics.ResolvePort(telemetryCfg.PrometheusPort) == authserverrunner.TLSListenerPort {
		return fmt.Errorf("diagnostics port %d conflicts with the auth server TLS listener port", authserverrunner.TLSListenerPort)
	}
	return nil
}

// loadAuthServerConfig loads the auth server RunConfig from a sibling file
// alongside the main config. The operator serializes authserver.RunConfig as a
// separate ConfigMap key (authserver-config.yaml).
// Returns nil with no error if the file does not exist.
func loadAuthServerConfig(configPath string) (*authserverconfig.RunConfig, error) {
	authServerPath := filepath.Join(filepath.Dir(configPath), "authserver-config.yaml")
	//nolint:gosec // path is user-supplied and intentionally read from the local filesystem
	authServerData, readErr := os.ReadFile(authServerPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read auth server config %s: %w", authServerPath, readErr)
	}
	var rc authserverconfig.RunConfig
	if unmarshalErr := yaml.Unmarshal(authServerData, &rc); unmarshalErr != nil {
		return nil, fmt.Errorf("failed to parse auth server config %s: %w", authServerPath, unmarshalErr)
	}
	slog.Info("auth server configuration loaded", "path", authServerPath)
	return &rc, nil
}

// discoverBackends initializes managers, discovers backends, and creates the
// backend client. Returns an empty backends list (with no error) when
// discovery succeeds but finds no backends (static or dynamic mode).
//
// In dynamic mode it also returns the IDs of the group's members that
// discovery left out (no URL yet, conversion failed), for the caller to
// reserve in the registry: they stay unroutable, but a composite step naming
// one is never resolved to another backend's tool. Static mode lists every
// configured backend, so it returns none.
//
// It also returns a closer for the audit log file the OBO audit event is
// written to, nil when there is none, which the caller releases once the
// registry is no longer used. discoverBackends releases it itself when it fails.
func discoverBackends(
	ctx context.Context,
	cfg *config.Config,
) ([]vmcp.Backend, []string, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, io.Closer, error) {
	return discoverBackendsUsing(ctx, cfg, discoverBackendsWithAudit)
}

// discoverBackendsUsing is discoverBackends with the discovery given. It opens
// the audit log the OBO audit event is written to (see obo.OpenAudit), which
// validates the audit configuration first, so an invalid one opens no file. The
// event follows the audit block the vMCP audit middleware follows. It releases
// the log when discover fails.
func discoverBackendsUsing(
	ctx context.Context,
	cfg *config.Config,
	discover func(context.Context, *config.Config, *slog.Logger, bool) (
		[]vmcp.Backend, []string, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, error),
) ([]vmcp.Backend, []string, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, io.Closer, error) {
	oboAuditLogger, oboAuditCloser, oboAuditEnabled, err := obo.OpenAudit(cfg.Audit)
	if err != nil {
		return nil, nil, nil, nil, nil, fmt.Errorf("failed to set up the OBO audit event: %w", err)
	}
	backends, unregistered, backendClient, outgoingRegistry, err := discover(ctx, cfg, oboAuditLogger, oboAuditEnabled)
	if err != nil {
		if oboAuditCloser != nil {
			if closeErr := oboAuditCloser.Close(); closeErr != nil {
				slog.Error(fmt.Sprintf("failed to close the OBO audit log: %v", closeErr))
			}
		}
		return nil, nil, nil, nil, nil, err
	}
	return backends, unregistered, backendClient, outgoingRegistry, oboAuditCloser, nil
}

// discoverBackendsWithAudit is discoverBackends with the OBO audit logger and
// its setting given.
func discoverBackendsWithAudit(
	ctx context.Context,
	cfg *config.Config,
	oboAuditLogger *slog.Logger,
	oboAuditEnabled bool,
) ([]vmcp.Backend, []string, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, error) {
	slog.Info("initializing outgoing authentication")
	envReader := &env.OSReader{}
	outgoingRegistry, err := authfactory.NewOutgoingAuthRegistry(
		ctx, envReader, authfactory.WithAudit(oboAuditLogger, oboAuditEnabled))
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to create outgoing authentication registry: %w", err)
	}

	backendClient, err := vmcpclient.NewHTTPBackendClient(
		outgoingRegistry,
		vmcpclient.WithRequestTimeoutResolver(backendRequestTimeoutResolver(cfg)),
	)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to create backend client: %w", err)
	}

	var discoverer aggregator.BackendDiscoverer
	var members discovery.Discoverer
	if len(cfg.Backends) > 0 {
		// Static mode: use pre-configured backends from config.
		slog.Info(fmt.Sprintf("Static mode: using %d pre-configured backends", len(cfg.Backends)))

		// Reconstruct per-backend HeaderForwardConfig from env vars the
		// operator emitted on this pod. Plaintext header values are inline
		// in the JSON manifest; secret-backed headers carry only identifiers
		// here and resolve later via secrets.EnvironmentProvider at request
		// time. Map keys are the normalized entry segment from the env-var
		// suffix; the discoverer normalizes Backend.Name through
		// ctrlutil.NormalizeHeaderForEnvVar to look up the matching entry.
		// Returns an empty map when no entry in the group declared
		// headerForward — the common case.
		discoverer = aggregator.NewUnifiedBackendDiscovererWithStaticBackends(
			cfg.Backends,
			cfg.OutgoingAuth,
			cfg.Group,
			readHeaderForwardFromEnv(os.Environ()),
		)
	} else {
		// Dynamic mode: discover backends at runtime from the active workload manager (K8s or local).
		slog.Info("dynamic mode: initializing group manager for backend discovery")
		// EnsureDefaultGroupExists is a no-op in Kubernetes (service account has no
		// create permission on MCPGroup CRDs). If the group does not exist,
		// Discover returns ErrGroupNotFound which is handled below.
		if err := migration.EnsureDefaultGroupExists(); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to ensure default group exists: %w", err)
		}
		groupsManager, err := groups.NewManager()
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to create groups manager: %w", err)
		}

		members, err = discovery.NewRuntimeDiscoverer(ctx)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to create backend discoverer: %w", err)
		}
		discoverer = aggregator.NewUnifiedBackendDiscoverer(members, groupsManager, cfg.OutgoingAuth)
	}

	backends, backendClient, outgoingRegistry, err := runDiscovery(
		ctx, cfg.Group, discoverer, backendClient, outgoingRegistry)
	if err != nil || members == nil {
		return backends, nil, backendClient, outgoingRegistry, err
	}
	unregistered, err := unregisteredMembers(ctx, members, cfg.Group, backends)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return backends, unregistered, backendClient, outgoingRegistry, nil
}

// unregisteredMembers returns the names of the workloads in group that have
// no backend in backends. A workload's name is its backend ID.
func unregisteredMembers(
	ctx context.Context, members discovery.Discoverer, group string, backends []vmcp.Backend,
) ([]string, error) {
	workloads, err := members.ListWorkloadsInGroup(ctx, group)
	if err != nil {
		return nil, fmt.Errorf("failed to list workloads in group %s: %w", group, err)
	}
	registered := make(map[string]struct{}, len(backends))
	for i := range backends {
		registered[backends[i].ID] = struct{}{}
	}
	var unregistered []string
	for _, w := range workloads {
		if _, ok := registered[w.Name]; !ok {
			unregistered = append(unregistered, w.Name)
		}
	}
	return unregistered, nil
}

// runDiscovery calls Discover on the provided discoverer and handles the zero-backends
// case. Extracted so tests can inject a stub discoverer without needing a real
// Kubernetes cluster or Docker daemon.
func runDiscovery(
	ctx context.Context,
	groupRef string,
	discoverer aggregator.BackendDiscoverer,
	backendClient vmcp.BackendClient,
	outgoingRegistry vmcpauth.OutgoingAuthRegistry,
) ([]vmcp.Backend, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, error) {
	slog.Info(fmt.Sprintf("Discovering backends in group: %s", groupRef))
	backends, err := discoverer.Discover(ctx, groupRef)
	if err != nil {
		// In Kubernetes mode the MCPGroup CRD is operator/user-managed and may
		// not exist yet. Treat a missing group as zero backends so vMCP can
		// start and serve once backends are registered later.
		if runtime.IsKubernetesRuntime() && errors.Is(err, groups.ErrGroupNotFound) {
			slog.Warn(fmt.Sprintf("Group %s not found - vmcp will start but have no backends to proxy", groupRef))
			return []vmcp.Backend{}, backendClient, outgoingRegistry, nil
		}
		return nil, nil, nil, fmt.Errorf("failed to discover backends: %w", err)
	}

	if len(backends) == 0 {
		slog.Warn(fmt.Sprintf("No backends discovered in group %s - vmcp will start but have no backends to proxy", groupRef))
		return []vmcp.Backend{}, backendClient, outgoingRegistry, nil
	}

	slog.Info(fmt.Sprintf("Discovered %d backends", len(backends)))
	return backends, backendClient, outgoingRegistry, nil
}
