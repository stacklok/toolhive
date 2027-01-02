// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/yosida95/uritemplate/v3"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	"github.com/stacklok/toolhive/pkg/vmcp/internal/backendtelemetry"
	"github.com/stacklok/toolhive/pkg/vmcp/internal/compositetools"
	"github.com/stacklok/toolhive/pkg/vmcp/router"
)

const (
	// stateStoreCleanupInterval is how often the in-memory workflow state store
	// purges stale entries. Matches the legacy server.New value (server.go:386).
	stateStoreCleanupInterval = 5 * time.Minute

	// stateStoreMaxAge is how long completed/failed workflows are retained.
	// Matches the legacy server.New value (server.go:386).
	stateStoreMaxAge = 1 * time.Hour
)

// coreVMCP is the concrete, identity-parameterized [VMCP] assembled by [New].
//
// It is stateless with respect to MCP sessions: every List/Lookup/Call
// re-derives the advertised capability view by health-filtering the backend
// registry and aggregating on demand ("the core filters, Serve caches" — caching
// is added by a Serve decorator, not here). It holds no context-coupled router:
// routing is performed through a [router.NewSessionRouter] bound to the freshly
// aggregated routing table, removing composite tools' dependency on
// context-injected capabilities (vmcp anti-pattern #1).
//
// Safe for concurrent use: all fields are read-only after construction except
// the cleanup guarded by closeOnce.
type coreVMCP struct {
	aggregator      aggregator.Aggregator
	backendRegistry vmcp.BackendRegistry
	backendClient   vmcp.BackendClient

	// health is the read-only backend health view used for capability filtering. It is the
	// healthMonitor below as a StatusProvider, or a true nil interface when monitoring is
	// disabled/failed (so filterHealthyBackends includes all backends rather than calling
	// through a typed-nil).
	health health.StatusProvider

	// healthMonitor is the backend health monitor the core owns: built and started in New,
	// stopped in Close, and exposed for reporting via BackendHealth. Nil when health
	// monitoring is disabled or failed to start. (#5443 reversal: the monitor's lifecycle
	// moved here from server.New/Serve so it has a single owner.)
	healthMonitor *health.Monitor

	// admission enforces the authorization decision for List* (filter) and
	// Call/Read/Get (deny) from one source. Never nil: New installs an allow-all
	// seam when authz is unconfigured.
	admission          Admission
	scopeAuthorization *vmcp.ScopeAuthorizationConfig

	// workflowDefs holds the validated composite-tool workflow definitions keyed
	// by advertised tool name.
	workflowDefs map[string]*composer.WorkflowDefinition

	// workflowAuditor owns the optional workflow audit log writer and is closed
	// with the core. Nil when workflow audit logging is disabled.
	workflowAuditor *audit.WorkflowAuditor

	// composerFactory builds a per-call composite-tool engine bound to a routing
	// table, generalizing server.New's sessionComposerFactory (server.go:393).
	composerFactory func(sessionRT *vmcp.RoutingTable, sessionTools []vmcp.Tool) composer.Composer

	// connectAnswerer converts a tools/call authorization-required error into a
	// URL elicitation answer. Nil means no conversion.
	connectAnswerer vmcp.ConnectAnswerer

	// stopStore stops the workflow state store's background cleanup goroutine.
	// Captured at construction (the store is created internally, not injected) so
	// Close is not a silent capability assertion. Guarded by closeOnce.
	stopStore func()

	// passedOverWarned records the composite steps warnPassedOverKeys has
	// logged, keyed by composite, step tool and key owner. Bounded by the
	// workflow definitions (fixed at New) times the group's workloads.
	passedOverWarned sync.Map

	// shadowWarned records the backend tools unshadowedTools has logged
	// as hidden by a composite of the same name, keyed by tool name and backend.
	// Bounded by the workflow definitions (fixed at New) times the group's
	// workloads.
	shadowWarned sync.Map

	closeOnce sync.Once
	closeErr  error
}

var (
	_ VMCP                      = (*coreVMCP)(nil)
	_ BackendCapabilitiesLookup = (*coreVMCP)(nil)
)

// New constructs the core [VMCP] by relocating the domain wiring that lives in
// server.New today (server.go:330-405): telemetry backend-client decoration, the
// optional workflow auditor, the in-memory state store and workflow engine, the
// per-session composer factory, and fail-fast workflow validation.
//
// cfg.Router is consumed only to build the workflow-validation engine (parity
// with server.New); the core does not route through it at request time. cfg's
// Aggregator, BackendRegistry, and BackendClient are required and New fails
// loudly when any is nil. The admission seam is built here from cfg.Authz (with
// cfg.ServerName); a nil cfg.Authz yields an allow-all seam.
func New(cfg *Config) (VMCP, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}

	// Build the admission seam before acquiring resources so a bad policy fails
	// fast without leaking the state store's cleanup goroutine.
	admission, err := newAdmission(cfg.Authz, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("failed to build admission seam: %w", err)
	}

	backendClient := cfg.BackendClient

	// Telemetry backend-client decoration must happen BEFORE building the workflow
	// engine so that workflow backend calls are instrumented (server.go:350-367).
	if cfg.TelemetryProvider != nil {
		decorated, err := backendtelemetry.MonitorBackends(
			context.Background(),
			cfg.TelemetryProvider.MeterProvider(),
			cfg.TelemetryProvider.TracerProvider(),
			cfg.BackendRegistry.List(context.Background()),
			backendClient,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to monitor backends: %w", err)
		}
		backendClient = decorated
	}

	// Workflow auditor (server.go:370-381).
	var workflowAuditor *audit.WorkflowAuditor
	if cfg.AuditConfig != nil {
		if err := cfg.AuditConfig.Validate(); err != nil {
			return nil, fmt.Errorf("invalid audit configuration: %w", err)
		}
		var err error
		workflowAuditor, err = audit.NewWorkflowAuditor(
			cfg.AuditConfig,
			audit.WithSubjectEnricher(cfg.AuditSubjectEnricher),
			audit.WithLogger(cfg.AuditLogger),
			audit.WithActorResolver(cfg.AuditActorResolver))
		if err != nil {
			return nil, fmt.Errorf("failed to create workflow auditor: %w", err)
		}
		slog.Info("workflow audit logging enabled")
	}
	closeWorkflowAuditor := func() error {
		if workflowAuditor == nil {
			return nil
		}
		if err := workflowAuditor.Close(); err != nil {
			slog.Warn("failed to close workflow auditor", "error", err)
			return err
		}
		return nil
	}

	// The elicitation handler depends only on the domain-typed ElicitationRequester
	// (#5436); no mcp-go types cross this boundary (vmcp anti-pattern #5).
	elicitationHandler := composer.NewDefaultElicitationHandler(cfg.Elicitation)

	// State store + workflow engine (server.go:386-387). The state store starts a
	// background cleanup goroutine immediately, so any error path after this point
	// must stop it to avoid a leak.
	stateStore := composer.NewInMemoryStateStore(stateStoreCleanupInterval, stateStoreMaxAge)

	// NewInMemoryStateStore returns *inMemoryStateStore, which owns that cleanup
	// goroutine. Capture its Stop here so Close releases it; warn loudly (rather
	// than a silent no-op, per go-style) if a future store swap drops the
	// capability, so a leaked goroutine is diagnosable instead of invisible.
	stopStore := func() {}
	if s, ok := stateStore.(interface{ Stop() }); ok {
		stopStore = s.Stop
	} else {
		slog.Warn("workflow state store exposes no Stop(); its cleanup goroutine will leak on Close",
			"type", fmt.Sprintf("%T", stateStore))
	}

	// Build workflow telemetry instruments once here so they are reused across all
	// per-call composer factories. Nil when TelemetryProvider is absent (disabled).
	// Uses the same metric names as the session-factory composite-tool decorator in
	// pkg/vmcp/server/sessionmanager so both execution paths emit into the same
	// Prometheus counters and histograms.
	instruments, err := newWorkflowInstruments(cfg.TelemetryProvider)
	if err != nil {
		stopStore()
		cleanupErr := closeWorkflowAuditor()
		return nil, errors.Join(
			fmt.Errorf("failed to create workflow telemetry instruments: %w", err),
			cleanupErr,
		)
	}

	// composerFactory builds a composite-tool engine bound to a specific routing
	// table. When telemetry is configured, it wraps the engine with OTEL metrics so
	// workflow executions are instrumented the same way as the session-factory path
	// (sessionmanager/factory.go). The telemetryComposer is in core_telemetry.go.
	composerFactory := func(sessionRT *vmcp.RoutingTable, sessionTools []vmcp.Tool) composer.Composer {
		engine := composer.NewWorkflowEngine(
			router.NewSessionRouter(sessionRT), backendClient, elicitationHandler,
			stateStore, workflowAuditor, sessionTools,
		)
		if instruments != nil {
			return &telemetryComposer{base: engine, instruments: instruments}
		}
		return engine
	}

	// Validate workflows fail-fast (server.go:400-405). The validation engine uses
	// cfg.Router; ValidateWorkflow checks structure (cycles, references) and does
	// not route, so the context-coupled default router is acceptable here.
	validationEngine := composer.NewWorkflowEngine(
		cfg.Router, backendClient, elicitationHandler, stateStore, workflowAuditor, nil,
	)
	workflowDefs, err := validateWorkflowDefs(validationEngine, cfg.WorkflowDefs)
	if err != nil {
		stopStore()
		cleanupErr := closeWorkflowAuditor()
		return nil, errors.Join(fmt.Errorf("workflow validation failed: %w", err), cleanupErr)
	}

	// Build and start the backend health monitor (#5443 reversal: the core owns its
	// lifecycle). The core filters capabilities with it and stops it in Close. It is started
	// with context.Background() and torn down via Close — like the state store — since New has
	// no request-scoped context. The monitor uses the undecorated backend client so health
	// checks do not emit backend-call telemetry. Built last so few error paths must stop it.
	healthMonitor, healthProvider, err := buildHealthMonitor(cfg)
	if err != nil {
		stopStore()
		cleanupErr := closeWorkflowAuditor()
		return nil, errors.Join(err, cleanupErr)
	}

	return &coreVMCP{
		aggregator:         cfg.Aggregator,
		backendRegistry:    cfg.BackendRegistry,
		backendClient:      backendClient,
		health:             healthProvider,
		healthMonitor:      healthMonitor,
		admission:          admission,
		scopeAuthorization: cfg.ScopeAuthorization.DeepCopy(),
		workflowDefs:       workflowDefs,
		workflowAuditor:    workflowAuditor,
		composerFactory:    composerFactory,
		stopStore:          stopStore,
		connectAnswerer:    cfg.ConnectAnswerer,
	}, nil
}

// buildHealthMonitor builds and starts the backend health monitor from cfg, returning the
// monitor (for Close/reporting) and its StatusProvider view (for capability filtering).
// Returns (nil, nil, nil) when health monitoring is not configured. A monitor that fails to
// start is logged and disabled — not fatal — preserving the legacy lenient behavior, so the
// returned monitor is nil in that case too. The StatusProvider is returned as a true nil
// interface when disabled so filterHealthyBackends does not call through a typed-nil.
func buildHealthMonitor(cfg *Config) (*health.Monitor, health.StatusProvider, error) {
	if cfg.HealthMonitorConfig == nil {
		slog.Info("health monitoring disabled")
		return nil, nil, nil
	}

	// Use the undecorated client so health checks do not emit backend-call telemetry.
	monitor, err := health.NewMonitor(
		cfg.BackendClient, cfg.BackendRegistry.List(context.Background()), *cfg.HealthMonitorConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create health monitor: %w", err)
	}

	if err := monitor.Start(context.Background()); err != nil {
		slog.Warn("failed to start health monitor, disabling health monitoring", "error", err)
		return nil, nil, nil
	}

	slog.Info("health monitoring enabled",
		"check_interval", cfg.HealthMonitorConfig.CheckInterval,
		"unhealthy_threshold", cfg.HealthMonitorConfig.UnhealthyThreshold,
		"timeout", cfg.HealthMonitorConfig.Timeout,
		"degraded_threshold", cfg.HealthMonitorConfig.DegradedThreshold)
	return monitor, monitor, nil
}

// BackendHealth returns the core's backend health reporter, or nil when health monitoring is
// disabled. The core owns the monitor's lifecycle (build/start in New, stop in Close); the
// transport layer uses this only to report on or sync backend health.
func (c *coreVMCP) BackendHealth() health.Reporter {
	if c.healthMonitor == nil {
		return nil
	}
	return c.healthMonitor
}

// ListTools health-filters the registry, aggregates backend capabilities on
// demand, appends the composite tools reachable in the current view, and returns
// only the tools identity may see (the read visibility check). CallTool still
// enforces the call check, so a listed tool can still be refused when called.
//
// A nil identity is treated as anonymous, consistent with
// session/types.ShouldAllowAnonymous — bound-session caller enforcement
// (ErrNilCaller/ErrUnauthorizedCaller) lives in the Serve session layer, not
// here. identity is never logged.
func (c *coreVMCP) ListTools(ctx context.Context, identity *auth.Identity) ([]vmcp.Tool, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}
	return c.admission.FilterTools(ctx, identity, c.advertisedTools(agg))
}

// ListResources health-filters the registry, aggregates resources on demand, and
// returns only those identity is admitted to read.
func (c *coreVMCP) ListResources(ctx context.Context, identity *auth.Identity) ([]vmcp.Resource, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}
	return c.admission.FilterResources(ctx, identity, agg.Resources)
}

// ListResourceTemplates health-filters the registry, aggregates resource
// templates on demand, and returns only those identity is admitted to read.
//
// Resource templates carry no admission entity of their own: the URI template is
// treated as the resource id, reusing the exact resource-read filter (the same
// per-item skip-on-error, log-and-continue decision ListResources applies). A
// template whose URI-template string is denied is withheld.
func (c *coreVMCP) ListResourceTemplates(
	ctx context.Context, identity *auth.Identity,
) ([]vmcp.ResourceTemplate, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}
	return c.filterResourceTemplates(ctx, identity, agg.ResourceTemplates)
}

// filterResourceTemplates applies the resource-read admission filter to templates
// by projecting each template's URI template onto a vmcp.Resource and reusing
// admission.FilterResources, so templates and resources share one decision path.
// The surviving URI templates select which templates are returned.
func (c *coreVMCP) filterResourceTemplates(
	ctx context.Context, identity *auth.Identity, templates []vmcp.ResourceTemplate,
) ([]vmcp.ResourceTemplate, error) {
	if len(templates) == 0 {
		return []vmcp.ResourceTemplate{}, nil
	}
	proxies := make([]vmcp.Resource, len(templates))
	for i := range templates {
		proxies[i] = vmcp.Resource{URI: templates[i].URITemplate, BackendID: templates[i].BackendID}
	}
	allowedProxies, err := c.admission.FilterResources(ctx, identity, proxies)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(allowedProxies))
	for i := range allowedProxies {
		allowed[allowedProxies[i].URI] = struct{}{}
	}
	filtered := make([]vmcp.ResourceTemplate, 0, len(templates))
	for i := range templates {
		if _, ok := allowed[templates[i].URITemplate]; ok {
			filtered = append(filtered, templates[i])
		}
	}
	return filtered, nil
}

// ListPrompts health-filters the registry, aggregates prompts on demand, and
// returns only those identity is admitted to get.
func (c *coreVMCP) ListPrompts(ctx context.Context, identity *auth.Identity) ([]vmcp.Prompt, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}
	return c.admission.FilterPrompts(ctx, identity, agg.Prompts)
}

// ListToolsWithPartial returns the tools advertised to identity and the partial
// flag from ONE aggregated view, so a caller needing both never pairs ListTools
// with Discover (two reads that can diverge). It runs only the tool filter — the
// same admission path ListTools uses — not the resource/template/prompt filters
// Discover runs.
func (c *coreVMCP) ListToolsWithPartial(ctx context.Context, identity *auth.Identity) ([]vmcp.Tool, []string, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, nil, err
	}
	tools, err := c.admission.FilterTools(ctx, identity, c.advertisedTools(agg))
	if err != nil {
		return nil, nil, err
	}
	return tools, aggFailedBackends(agg, "tools/list"), nil
}

// ListResourcesWithPartial returns the resources and resource templates
// advertised to identity, and the failed-backend IDs, from ONE aggregated view.
// The two lists are returned together because a resources list_changed resync
// must apply a single partial decision to both stores.
func (c *coreVMCP) ListResourcesWithPartial(
	ctx context.Context, identity *auth.Identity,
) ([]vmcp.Resource, []vmcp.ResourceTemplate, []string, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	resources, err := c.admission.FilterResources(ctx, identity, agg.Resources)
	if err != nil {
		return nil, nil, nil, err
	}
	templates, err := c.filterResourceTemplates(ctx, identity, agg.ResourceTemplates)
	if err != nil {
		return nil, nil, nil, err
	}
	return resources, templates, aggFailedBackends(agg, "resources/list", "resources/templates/list"), nil
}

// ListPromptsWithPartial returns the prompts advertised to identity and the
// failed-backend IDs from ONE aggregated view. See ListToolsWithPartial.
func (c *coreVMCP) ListPromptsWithPartial(ctx context.Context, identity *auth.Identity) ([]vmcp.Prompt, []string, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, nil, err
	}
	prompts, err := c.admission.FilterPrompts(ctx, identity, agg.Prompts)
	if err != nil {
		return nil, nil, err
	}
	return prompts, aggFailedBackends(agg, "prompts/list"), nil
}

// aggFailedBackends returns, sorted, the IDs of the backends whose items of one
// kind are unknown in agg: those that failed their capability query (recorded in
// the metadata) and those that answered but could not list one of methods now
// (agg.UnavailableLists). Both must keep their previous items on a resync, since
// an empty list for them means "unknown", not "none". It returns nil when agg is
// absent or nothing failed.
func aggFailedBackends(agg *aggregator.AggregatedCapabilities, methods ...string) []string {
	if agg == nil {
		return nil
	}
	failed := map[string]struct{}{}
	if agg.Metadata != nil {
		for _, id := range agg.Metadata.FailedBackends {
			failed[id] = struct{}{}
		}
	}
	for id, unavailable := range agg.UnavailableLists {
		for _, method := range methods {
			if slices.Contains(unavailable, method) {
				failed[id] = struct{}{}
				break
			}
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(failed))
}

// Discover aggregates backend capabilities ONCE and derives all four
// capability-presence flags from that single view, applying the exact same
// admission-filter code paths ListTools/ListResources/ListResourceTemplates/
// ListPrompts each apply independently (advertisedTools+FilterTools,
// FilterResources, filterResourceTemplates, FilterPrompts). Sharing those
// helpers against one aggregatedView call -- rather than reimplementing the
// filtering -- is what guarantees a flag can never drift from what the
// corresponding List* verb would show for the same identity.
func (c *coreVMCP) Discover(ctx context.Context, identity *auth.Identity) (DiscoverCapabilities, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return DiscoverCapabilities{}, err
	}

	tools, err := c.admission.FilterTools(ctx, identity, c.advertisedTools(agg))
	if err != nil {
		return DiscoverCapabilities{}, err
	}
	resources, err := c.admission.FilterResources(ctx, identity, agg.Resources)
	if err != nil {
		return DiscoverCapabilities{}, err
	}
	templates, err := c.filterResourceTemplates(ctx, identity, agg.ResourceTemplates)
	if err != nil {
		return DiscoverCapabilities{}, err
	}
	prompts, err := c.admission.FilterPrompts(ctx, identity, agg.Prompts)
	if err != nil {
		return DiscoverCapabilities{}, err
	}

	return DiscoverCapabilities{
		HasTools:             len(tools) > 0,
		HasResources:         len(resources) > 0,
		HasResourceTemplates: len(templates) > 0,
		HasPrompts:           len(prompts) > 0,
		Partial:              agg.Metadata != nil && agg.Metadata.Partial,
	}, nil
}

// LookupTool resolves an advertised tool name (incl. composite tools) to its
// capability without invoking it. It delegates to ListTools, so it applies the
// same health/advertising AND visibility view: a name that is unknown, unadvertised,
// or not visible to identity returns vmcp.ErrNotFound. A visible tool can still be
// refused when called, because CallTool runs its own tool:call check.
func (c *coreVMCP) LookupTool(ctx context.Context, identity *auth.Identity, name string) (*vmcp.Tool, error) {
	ctx = withExplicitIdentity(ctx, identity)

	tools, err := c.ListTools(ctx, identity)
	if err != nil {
		return nil, err
	}
	for i := range tools {
		if tools[i].Name == name {
			tool := tools[i]
			return &tool, nil
		}
	}
	return nil, fmt.Errorf("%w: tool %q", vmcp.ErrNotFound, name)
}

// LookupResource resolves an advertised resource URI to its capability without
// reading it. Delegates to ListResources, so a URI that is unknown, unadvertised,
// or denied to identity returns vmcp.ErrNotFound.
//
// A URI backed by a resource TEMPLATE resolves too. Resolution order is:
//
//  1. Exact match against the advertised concrete resources.
//  2. Exact template-string match (the form a resources/subscribe or completion
//     ref/resource carries).
//  3. Reject a URI over MaxResourceURILength without matching or echoing it.
//  4. Match a concrete URI against an admission-filtered template expansion.
//
// The templates are the same view ListResourceTemplates advertises, keeping
// subscribe's admission aligned with read: any URI ReadResource would serve is a
// valid subscription target.
func (c *coreVMCP) LookupResource(ctx context.Context, identity *auth.Identity, uri string) (*vmcp.Resource, error) {
	ctx = withExplicitIdentity(ctx, identity)

	resources, err := c.ListResources(ctx, identity)
	if err != nil {
		return nil, err
	}
	for i := range resources {
		if resources[i].URI == uri {
			resource := resources[i]
			return &resource, nil
		}
	}

	templates, err := c.ListResourceTemplates(ctx, identity)
	if err != nil {
		return nil, err
	}
	// Exact template-string matches precede the cap check because clients can
	// subscribe to or reference the advertised template itself.
	for i := range templates {
		if templates[i].URITemplate == uri {
			return &vmcp.Resource{
				URI:         templates[i].URITemplate,
				Name:        templates[i].Name,
				Description: templates[i].Description,
				MimeType:    templates[i].MimeType,
				BackendID:   templates[i].BackendID,
			}, nil
		}
	}

	// Template matching is superlinear in URI length and uncancellable, so an
	// oversize client URI is rejected before matching. Log the length, never the URI.
	if len(uri) > vmcp.MaxResourceURILength {
		slog.Warn("skipping template matching for resource URI over length cap",
			"length", len(uri), "max", vmcp.MaxResourceURILength)
		return nil, fmt.Errorf("%w: resource URI exceeds %d bytes", vmcp.ErrNotFound, vmcp.MaxResourceURILength)
	}

	for i := range templates {
		// Each match is uncancellable, so check between templates to stop
		// promptly once the request is cancelled or times out.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if templateMatches(templates[i].URITemplate, uri) {
			// Project the template onto a resource (the same projection
			// filterResourceTemplates uses) so lookup and list agree on the shape.
			return &vmcp.Resource{
				URI:         templates[i].URITemplate,
				Name:        templates[i].Name,
				Description: templates[i].Description,
				MimeType:    templates[i].MimeType,
				BackendID:   templates[i].BackendID,
			}, nil
		}
	}

	return nil, fmt.Errorf("%w: resource %q", vmcp.ErrNotFound, uri)
}

// templateMatches reports whether the RFC 6570 URI template matches uri. An
// invalid template string reports no match (it was already logged and skipped
// at routing-table construction).
func templateMatches(tmplStr, uri string) bool {
	// An oversized client-supplied URI is a non-match; see vmcp.MaxResourceURILength.
	if len(uri) > vmcp.MaxResourceURILength {
		return false
	}
	tmpl, err := uritemplate.New(tmplStr)
	if err != nil {
		return false
	}
	return tmpl.Match(uri) != nil
}

// LookupPrompt resolves an advertised prompt name to its capability without
// retrieving it. Delegates to ListPrompts, so a name that is unknown, unadvertised,
// or denied to identity returns vmcp.ErrNotFound.
func (c *coreVMCP) LookupPrompt(ctx context.Context, identity *auth.Identity, name string) (*vmcp.Prompt, error) {
	ctx = withExplicitIdentity(ctx, identity)

	prompts, err := c.ListPrompts(ctx, identity)
	if err != nil {
		return nil, err
	}
	for i := range prompts {
		if prompts[i].Name == name {
			prompt := prompts[i]
			return &prompt, nil
		}
	}
	return nil, fmt.Errorf("%w: prompt %q", vmcp.ErrNotFound, name)
}

// ListBackends returns the backends visible to identity. In admin mode
// (filterUnauthorized=false) it returns the full group registry as-is — no
// aggregation, no admission, no health filter. In authorized mode it returns only
// the backends the identity is admitted at least one capability on. See the [VMCP]
// interface contract for the full semantics.
func (c *coreVMCP) ListBackends(
	ctx context.Context, identity *auth.Identity, filterUnauthorized bool,
) ([]vmcp.Backend, error) {
	ctx = withExplicitIdentity(ctx, identity)

	all := c.backendRegistry.List(ctx)
	if !filterUnauthorized {
		return all, nil
	}
	// An empty group has nothing to authorize: return an empty (non-nil) set rather
	// than aggregating, which would surface the aggregator's "no backends returned
	// capabilities" sentinel as an error and make the authorized view disagree with
	// the admin view for the same empty group. A non-empty group whose backends are
	// all unreachable still errors (consistent with ListTools) — that is a live
	// failure, not an empty answer.
	if len(all) == 0 {
		return []vmcp.Backend{}, nil
	}
	return c.authorizedBackends(ctx, identity, all)
}

// LookupBackend resolves a single backend id in the authorized view, mirroring
// LookupTool: it delegates to ListBackends(ctx, identity, true) and returns
// vmcp.ErrNotFound for an id that view does not contain (unknown, out-of-group, or
// unauthorized).
func (c *coreVMCP) LookupBackend(
	ctx context.Context, identity *auth.Identity, backendID string,
) (*vmcp.Backend, error) {
	ctx = withExplicitIdentity(ctx, identity)

	backends, err := c.ListBackends(ctx, identity, true)
	if err != nil {
		return nil, err
	}
	for i := range backends {
		if backends[i].ID == backendID {
			backend := backends[i]
			return &backend, nil
		}
	}
	return nil, fmt.Errorf("%w: backend %q", vmcp.ErrNotFound, backendID)
}

// LookupBackendCapabilities implements BackendCapabilitiesLookup. It takes the
// registry once and decides everything from that one snapshot.
//
// An empty registry has no backend to find, so every backendID gets
// vmcp.ErrNotFound without aggregating, as LookupBackend answers it. Otherwise
// every backendID is first looked up in one aggregation of the backends the
// lists include, so conflict resolution matches the lists; a backend the lists
// include that offers identity something there is answered from that
// aggregation alone, after admission of its own items only. When the lists
// include every backend, that aggregation is the whole registry's too and
// decides every other outcome, including its error. Otherwise every other
// outcome (unknown name, hidden, nothing admitted, failed discovery, left out
// for its health) is decided from an aggregation of the whole registry, as
// ListBackends aggregates it.
//
// So, for a given registry and health state, every refusal (vmcp.ErrNotFound
// or vmcp.ErrBackendUnavailable) runs the same aggregations, and in each of them
// runs admission over every item once (padRefusal), as filtering the whole view
// does, whichever backendID it names: neither its time nor an aggregation
// error's 503 tells an unknown name from a backend identity cannot see. When no
// backend in the whole registry answers, every name gets that error, which a
// list call answers with 503.
func (c *coreVMCP) LookupBackendCapabilities(
	ctx context.Context, identity *auth.Identity, backendID string,
) (*AdmittedBackendCapabilities, error) {
	ctx = withExplicitIdentity(ctx, identity)

	all := c.backendRegistry.List(ctx)
	if len(all) == 0 {
		return nil, backendNotFound(backendID)
	}
	healthy := filterHealthyBackends(all, c.health)

	caps, agg, err := c.admittedIn(ctx, identity, healthy, backendID)
	if len(healthy) == len(all) {
		// healthy is all of the registry: a second aggregation of the same
		// backends could only disagree with this one.
		switch {
		case err != nil:
			return nil, err
		case caps == nil || !hasBackend(all, backendID):
			c.padRefusal(ctx, identity, agg, backendID)
			return nil, backendNotFound(backendID)
		}
		return caps, nil
	}
	if err != nil && (ctx.Err() != nil || !errors.Is(err, aggregator.ErrNoBackendCapabilities)) {
		return nil, err
	}
	if caps != nil && hasBackend(healthy, backendID) {
		return caps, nil
	}
	c.padRefusal(ctx, identity, agg, backendID)
	return nil, c.refuseFromRegistry(ctx, identity, all, healthy, backendID)
}

// refuseFromRegistry returns LookupBackendCapabilities' error for a backendID
// the lists' aggregation did not answer, decided from an aggregation of the
// whole registry, all. When no backend there answers, the error is returned as
// it is, so the caller can answer it as an outage: it depends on no name.
func (c *coreVMCP) refuseFromRegistry(
	ctx context.Context, identity *auth.Identity, all, healthy []vmcp.Backend, backendID string,
) error {
	visible, agg, err := c.admittedIn(ctx, identity, all, backendID)
	if err != nil {
		return err
	}
	c.padRefusal(ctx, identity, agg, backendID)
	switch {
	case visible == nil || !hasBackend(all, backendID):
		return backendNotFound(backendID)
	case hasBackend(healthy, backendID):
		// In the lists' backends, but it contributed nothing to their
		// aggregation, while the whole registry's has it: its discovery
		// changed between the two.
		return fmt.Errorf("%w: backend %q could not be discovered consistently now",
			vmcp.ErrBackendUnavailable, backendID)
	}
	return fmt.Errorf("%w: backend %q is left out of the lists for its health status",
		vmcp.ErrBackendUnavailable, backendID)
}

// padRefusal runs admission over agg's items of every backend but backendID,
// whose items admittedIn has checked already, and discards the result. So a
// refusal decided from agg checks every item in agg once, with the same
// authorizer calls the lists make, whichever backendID it names: an unknown
// name costs what a hidden backend with many items costs. Nothing it does
// changes the refusal: no item it admits is returned, an error it meets is
// dropped, and it stops once ctx ends. A nil agg, from an aggregation in which
// no backend answered, has no items to check.
func (c *coreVMCP) padRefusal(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, backendID string,
) {
	if agg == nil {
		return
	}
	_, _ = c.admitted(ctx, identity, agg, func(id string) bool { return id != backendID })
}

// hasBackend reports whether backends holds a backend with the non-empty id.
func hasBackend(backends []vmcp.Backend, id string) bool {
	return id != "" && slices.ContainsFunc(backends, func(b vmcp.Backend) bool { return b.ID == id })
}

// backendNotFound is LookupBackendCapabilities' vmcp.ErrNotFound for id.
func backendNotFound(id string) error {
	return fmt.Errorf("%w: backend %q", vmcp.ErrNotFound, id)
}

// admittedIn aggregates backends and returns what identity is admitted to on
// backendID there, with an error for each of backendID's transiently
// unavailable lists, or nil when it offers identity nothing, along with the
// aggregation. A failed aggregation, including one in which no backend
// answered (aggregator.ErrNoBackendCapabilities), returns its error and no
// aggregation.
func (c *coreVMCP) admittedIn(
	ctx context.Context, identity *auth.Identity, backends []vmcp.Backend, backendID string,
) (*AdmittedBackendCapabilities, *aggregator.AggregatedCapabilities, error) {
	agg, err := c.aggregateBackends(ctx, backends)
	if err != nil {
		return nil, nil, err
	}
	caps, err := c.admittedOn(ctx, identity, agg, backendID)
	if err != nil || caps == nil {
		return nil, agg, err
	}
	for _, method := range agg.UnavailableLists[backendID] {
		if caps.ListErrors == nil {
			caps.ListErrors = map[string]error{}
		}
		caps.ListErrors[method] = fmt.Errorf("%w: backend %q could not list %s now",
			vmcp.ErrBackendUnavailable, backendID, method)
	}
	return caps, agg, nil
}

// admittedOn is admitted for the one backend backendID, or nil when identity is
// admitted to nothing on it.
func (c *coreVMCP) admittedOn(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, backendID string,
) (*AdmittedBackendCapabilities, error) {
	caps, err := c.admitted(ctx, identity, agg, func(id string) bool { return id == backendID })
	if err != nil {
		return nil, err
	}
	if len(caps.Tools) == 0 && len(caps.Resources) == 0 &&
		len(caps.ResourceTemplates) == 0 && len(caps.Prompts) == 0 {
		return nil, nil
	}
	return caps, nil
}

// admitted runs admission over agg's items whose backend keep accepts, with
// the same filters the List* methods apply, and returns what it lets through.
// It stops between kinds of item once ctx ends. Composite tools are not in
// agg.Tools: they have no backend. A backend tool named like a configured
// composite is not offered either (unshadowedTools), as tools/list does not
// list it.
func (c *coreVMCP) admitted(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, keep func(string) bool,
) (*AdmittedBackendCapabilities, error) {
	tools, err := c.admission.FilterTools(ctx, identity, ofBackend(c.unshadowedTools(agg.Tools), keep,
		func(t vmcp.Tool) string { return t.BackendID }))
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	resources, err := c.admission.FilterResources(ctx, identity, ofBackend(agg.Resources, keep,
		func(r vmcp.Resource) string { return r.BackendID }))
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	templates, err := c.filterResourceTemplates(ctx, identity, ofBackend(agg.ResourceTemplates, keep,
		func(t vmcp.ResourceTemplate) string { return t.BackendID }))
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	prompts, err := c.admission.FilterPrompts(ctx, identity, ofBackend(agg.Prompts, keep,
		func(p vmcp.Prompt) string { return p.BackendID }))
	if err != nil {
		return nil, err
	}
	return &AdmittedBackendCapabilities{
		Tools: tools, Resources: resources, ResourceTemplates: templates, Prompts: prompts,
	}, nil
}

// ofBackend returns a new slice of the items whose backend keep accepts, in order.
func ofBackend[T any](items []T, keep func(string) bool, backend func(T) string) []T {
	out := make([]T, 0)
	for _, item := range items {
		if keep(backend(item)) {
			out = append(out, item)
		}
	}
	return out
}

// InvalidateCapabilityCache implements VMCP.InvalidateCapabilityCache. It
// type-asserts the configured aggregator to aggregator.CacheInvalidator and
// delegates; when the aggregator does not implement it, the call is a WARN-logged
// no-op — not a silent one — because a caller relying on invalidation (the
// list_changed resync path) needs to know the request had no effect (go-style:
// no silent no-ops).
func (c *coreVMCP) InvalidateCapabilityCache() {
	invalidator, ok := c.aggregator.(aggregator.CacheInvalidator)
	if !ok {
		slog.Warn("capability cache invalidation requested but the configured aggregator does not support it",
			"aggregatorType", fmt.Sprintf("%T", c.aggregator))
		return
	}
	invalidator.InvalidateAll()
}

// Close stops the workflow state store's cleanup goroutine, closes the optional
// workflow auditor, and stops the health monitor. It returns cleanup errors from
// the first call, and is idempotent: the underlying cleanup work is guarded by
// sync.Once and subsequent calls return nil.
func (c *coreVMCP) Close() error {
	ran := false
	c.closeOnce.Do(func() {
		ran = true
		c.stopStore()
		if c.workflowAuditor != nil {
			if err := c.workflowAuditor.Close(); err != nil {
				slog.Warn("failed to close workflow auditor", "error", err)
				c.closeErr = errors.Join(c.closeErr, err)
			}
		}
		if c.healthMonitor != nil {
			if err := c.healthMonitor.Stop(); err != nil {
				slog.Warn("failed to stop health monitor", "error", err)
				c.closeErr = errors.Join(c.closeErr, err)
			}
		}
	})
	if !ran {
		return nil
	}
	return c.closeErr
}

// aggregatedView health-filters the backend registry and aggregates capabilities
// on demand. The core holds no per-session capability cache (the core filters,
// Serve caches): every List/Lookup/Call re-derives the advertised view, so a
// lookup-then-call flow aggregates twice. This is intentional — caching is the
// Serve layer's responsibility, not the core's (vmcp anti-patterns #8/#9).
//
// The view's routing table lists in WorkloadIDs every registry backend,
// healthy or not, and every configured member the registry holds as reserved
// (vmcp.ReservedIDLister: known without a routable backend), so a composite
// step "{workloadID}.{tool}" naming such a workload is never resolved to
// another backend's tool literally named that way (router.ResolveToolRef). A
// reserved member gets no routing entries, so it stays unroutable. A registry
// that does not implement vmcp.ReservedIDLister has no reserved members.
func (c *coreVMCP) aggregatedView(ctx context.Context) (*aggregator.AggregatedCapabilities, error) {
	// Reservations are read both before and after List, so a member that
	// moves between the two sets while they are read is in at least one:
	// reserved then upserted is caught by the first read, listed then reserved
	// by the second. All three reads happen before the (possibly slow)
	// aggregation, so the window is a few map reads, not a backend round trip.
	reserved := reservedIDs(c.backendRegistry)
	all := c.backendRegistry.List(ctx)
	reserved = append(reserved, reservedIDs(c.backendRegistry)...)
	agg, err := c.aggregateBackends(ctx, filterHealthyBackends(all, c.health))
	if err != nil || agg.RoutingTable == nil {
		return agg, err
	}
	// Shallow copies: the aggregator may share agg and its routing table with
	// other callers (cachingAggregator), so neither is modified in place.
	rt := *agg.RoutingTable
	rt.WorkloadIDs = make(map[string]struct{}, len(all)+len(reserved))
	for i := range all {
		rt.WorkloadIDs[all[i].ID] = struct{}{}
	}
	for _, id := range reserved {
		rt.WorkloadIDs[id] = struct{}{}
	}
	view := *agg
	view.RoutingTable = &rt
	return &view, nil
}

// reservedIDs returns the registry's reserved member IDs, or nil when the
// registry does not implement vmcp.ReservedIDLister.
func reservedIDs(registry vmcp.BackendRegistry) []string {
	if lister, ok := registry.(vmcp.ReservedIDLister); ok {
		return lister.ReservedIDs()
	}
	return nil
}

// aggregateBackends aggregates capabilities across the given backends. The caller
// decides the backend set: aggregatedView passes the health-filtered subset (the
// data path), while authorizedBackends passes the full registry (backend
// visibility, per #5741: health is a status, not a visibility filter). It exists so
// both share one aggregation error-wrap. Unreachable backends fail their live
// capability query and simply contribute nothing.
func (c *coreVMCP) aggregateBackends(
	ctx context.Context, backends []vmcp.Backend,
) (*aggregator.AggregatedCapabilities, error) {
	agg, err := c.aggregator.AggregateCapabilities(ctx, backends)
	if err != nil {
		return nil, fmt.Errorf("capability aggregation failed: %w", err)
	}
	return agg, nil
}

// authorizedBackends returns the subset of all on which identity is admitted at
// least one capability. It aggregates over the full set (no health filter — #5741),
// runs the same admission seam List{Tools,Resources,Prompts} use, and unions the
// surviving capabilities' BackendIDs. Composite tools are excluded (agg.Tools, not
// advertisedTools): they are workflows with no single backend, so they cannot make
// a backend visible. A backend tool named like a configured composite does not
// count either (unshadowedTools). Callers guard the empty-group case before
// calling this (see ListBackends) so an empty group never reaches the
// aggregator's "no backends" sentinel here.
func (c *coreVMCP) authorizedBackends(
	ctx context.Context, identity *auth.Identity, all []vmcp.Backend,
) ([]vmcp.Backend, error) {
	agg, err := c.aggregateBackends(ctx, all)
	if err != nil {
		return nil, err
	}

	tools, err := c.admission.FilterTools(ctx, identity, c.unshadowedTools(agg.Tools))
	if err != nil {
		return nil, err
	}
	resources, err := c.admission.FilterResources(ctx, identity, agg.Resources)
	if err != nil {
		return nil, err
	}
	prompts, err := c.admission.FilterPrompts(ctx, identity, agg.Prompts)
	if err != nil {
		return nil, err
	}

	allowed := make(map[string]struct{})
	for i := range tools {
		allowed[tools[i].BackendID] = struct{}{}
	}
	for i := range resources {
		allowed[resources[i].BackendID] = struct{}{}
	}
	for i := range prompts {
		allowed[prompts[i].BackendID] = struct{}{}
	}

	out := make([]vmcp.Backend, 0, len(allowed))
	for i := range all {
		if _, ok := allowed[all[i].ID]; ok {
			out = append(out, all[i])
		}
	}
	return out, nil
}

// advertisedTools returns the aggregated backend tools, without those named
// like a configured composite, followed by the served composite tools.
//
// Composite tools must be added here rather than by a Serve decorator: decorators
// may only SUBTRACT reachability ([VMCP] contract), so the core is the only layer
// that can advertise them.
func (c *coreVMCP) advertisedTools(agg *aggregator.AggregatedCapabilities) []vmcp.Tool {
	return c.advertisedToolsWith(agg, c.accessibleComposites(agg))
}

// advertisedToolsWith is advertisedTools against an ALREADY-RESOLVED composite set.
// CallTool needs the same composites map for its own dispatch, and resolving it is
// not free (FilterWorkflowDefsForSession + FilterWorkflowDefsByAnnotations +
// ConvertWorkflowDefsToTools), so it resolves once and passes the result here
// rather than having this recompute it.
func (c *coreVMCP) advertisedToolsWith(
	agg *aggregator.AggregatedCapabilities, defs map[string]*composer.WorkflowDefinition,
) []vmcp.Tool {
	backend := c.unshadowedTools(agg.Tools)
	if len(defs) == 0 {
		return backend
	}

	composite := compositetools.ConvertWorkflowDefsToTools(defs, stepAnnotationResolver(agg))
	out := make([]vmcp.Tool, 0, len(backend)+len(composite))
	out = append(out, backend...)
	out = append(out, composite...)
	return out
}

// unshadowedTools returns tools without the backend tools named like a
// configured composite. A configured composite owns its name: composite names
// are operator configuration, so the rule is fixed by configuration and does
// not depend on the caller, on admission or on backend health. While the
// composite cannot be served, the name is answered as unavailable (CallTool)
// and never runs the backend tool. tools/list, the per-backend list answer and
// the backend visibility check all read the backend tools through here. The
// backend tool stays in the routing table, so a composite step can still call
// it. A sign-in tool is never hidden: its name is reserved, and a composite of
// that name is withheld instead (withoutReservedNames). Each hidden tool is
// logged at WARN once per process per tool name and backend. It returns tools
// itself, without copying, when nothing is hidden; the copy is made at the
// first hidden tool.
func (c *coreVMCP) unshadowedTools(tools []vmcp.Tool) []vmcp.Tool {
	if len(c.workflowDefs) == 0 {
		return tools
	}
	var out []vmcp.Tool
	for i := range tools {
		if _, shadowed := c.workflowDefs[tools[i].Name]; !shadowed || tools[i].SignIn != nil {
			if out != nil {
				out = append(out, tools[i])
			}
			continue
		}
		if out == nil {
			out = make([]vmcp.Tool, i, len(tools)-1)
			copy(out, tools[:i])
		}
		if _, seen := c.shadowWarned.LoadOrStore(tools[i].Name+"\x00"+tools[i].BackendID, struct{}{}); !seen {
			slog.Warn("backend tool is hidden by the composite tool of the same name",
				"tool", tools[i].Name, "backend", tools[i].BackendID)
		}
	}
	if out == nil {
		return tools
	}
	return out
}

// accessibleComposites returns the composite-tool definitions the core advertises
// (and therefore executes) for agg's view: those whose every tool step is reachable
// in the routing table AND whose explicit annotations do not contradict the derived
// safety floor. On an annotation contradiction the offending composite is dropped
// (with a warning) so CallTool and ListTools share the same set. A backend tool
// named like a configured composite is hidden whether or not the composite is
// served here (unshadowedTools).
//
// This is the single source of truth shared by advertisedTools (what ListTools shows)
// and CallTool (what executes), so a withheld composite is never executed — advertised
// equals executed. Returns nil when there are no composites.
func (c *coreVMCP) accessibleComposites(
	agg *aggregator.AggregatedCapabilities,
) map[string]*composer.WorkflowDefinition {
	if len(c.workflowDefs) == 0 {
		return nil
	}

	c.warnPassedOverKeys(agg.RoutingTable)
	defs := withoutReservedNames(
		compositetools.FilterWorkflowDefsForSession(c.workflowDefs, agg.RoutingTable), agg.SignInNames)
	if len(defs) == 0 {
		return nil
	}
	// Annotation guardrail: drop contradicting composites so CallTool and
	// ListTools share the same set (advertised equals executed).
	return compositetools.FilterWorkflowDefsByAnnotations(defs, stepAnnotationResolver(agg))
}

// warnPassedOverKeys logs a composite step whose reference is the exact
// routing key of one backend's tool but names another workload, so resolution
// passes that key over (router.PassedOverKeyOwner): the step reaches the named
// workload's tool, or the composite drops out of tools/list when that workload
// has none. Each composite step and key owner is logged once per process, so
// the volume is bounded by configuration, not by the request rate.
func (c *coreVMCP) warnPassedOverKeys(rt *vmcp.RoutingTable) {
	for name, def := range c.workflowDefs {
		for i := range def.Steps {
			step := &def.Steps[i]
			if step.Type == composer.StepTypeForEach && step.InnerStep != nil {
				step = step.InnerStep
			}
			if step.Type != composer.StepTypeTool {
				continue
			}
			owner, named, ok := router.PassedOverKeyOwner(rt, step.Tool)
			if !ok {
				continue
			}
			if _, seen := c.passedOverWarned.LoadOrStore(name+"\x00"+step.Tool+"\x00"+owner, struct{}{}); seen {
				continue
			}
			slog.Warn("composite tool step names a workload, so another backend's tool of that exact name is not used",
				"composite", name, "step_tool", step.Tool, "named_workload", named, "key_owner", owner)
		}
	}
}

// withoutReservedNames returns defs without the composites named like a sign-in
// tool in signInNames, which are reserved for the sign-in answer. It returns
// defs itself when none is.
func withoutReservedNames(
	defs map[string]*composer.WorkflowDefinition, signInNames map[string]string,
) map[string]*composer.WorkflowDefinition {
	if len(signInNames) == 0 {
		return defs
	}
	reserved := make(map[string]struct{}, len(signInNames))
	for _, name := range signInNames {
		reserved[name] = struct{}{}
	}
	var out map[string]*composer.WorkflowDefinition
	for name := range defs {
		if _, ok := reserved[name]; !ok {
			continue
		}
		if out == nil {
			out = maps.Clone(defs)
		}
		slog.Debug("omitting composite tool whose name is reserved for a sign-in tool", "tool", name)
		delete(out, name)
	}
	if out == nil {
		return defs
	}
	return out
}

// stepAnnotationResolver returns a StepAnnotationResolver that maps a composite
// tool's step reference ("{workloadID}.{toolName}") to the backend tool's
// annotations, using agg's routing table and aggregated tools. Resolution goes
// through the shared router.ResolveToolRef primitive (the same path
// isToolStepAccessible uses), so accessibility filtering and annotation
// resolution cannot drift. Unknown step tools resolve to nil annotations
// (treated conservatively by the derivation).
func stepAnnotationResolver(agg *aggregator.AggregatedCapabilities) compositetools.StepAnnotationResolver {
	annByName := make(map[string]*vmcp.ToolAnnotations, len(agg.Tools))
	for i := range agg.Tools {
		if agg.Tools[i].Annotations != nil {
			annByName[agg.Tools[i].Name] = agg.Tools[i].Annotations
		}
	}
	return func(stepTool string) *vmcp.ToolAnnotations {
		resolvedName, ok := router.ResolveToolRef(agg.RoutingTable, stepTool)
		if !ok {
			return nil
		}
		return annByName[resolvedName]
	}
}

// validateConfig checks New's required inputs and the elicitation contract,
// keeping New itself within the cyclomatic-complexity budget. Returns a
// vmcp.ErrInvalidConfig-wrapped error on the first violation.
func validateConfig(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("%w: nil core config", vmcp.ErrInvalidConfig)
	}
	if cfg.Aggregator == nil {
		return fmt.Errorf("%w: Aggregator is required", vmcp.ErrInvalidConfig)
	}
	if cfg.Router == nil {
		return fmt.Errorf("%w: Router is required", vmcp.ErrInvalidConfig)
	}
	if cfg.BackendRegistry == nil {
		return fmt.Errorf("%w: BackendRegistry is required", vmcp.ErrInvalidConfig)
	}
	if cfg.BackendClient == nil {
		return fmt.Errorf("%w: BackendClient is required", vmcp.ErrInvalidConfig)
	}
	// Fail fast on the elicitation contract: a workflow with an elicitation step run
	// against a nil Elicitation would nil-deref deep inside the engine at call time
	// (the legacy server.New path always wired a non-nil adapter). Reject it at
	// construction so the misconfiguration surfaces at startup, not mid-workflow.
	if cfg.Elicitation == nil && workflowsRequireElicitation(cfg.WorkflowDefs) {
		return fmt.Errorf(
			"%w: Elicitation is required when a workflow contains an elicitation step", vmcp.ErrInvalidConfig)
	}
	if err := cfg.ScopeAuthorization.Validate(); err != nil {
		return fmt.Errorf("%w: scope authorization: %w", vmcp.ErrInvalidConfig, err)
	}
	if cfg.ScopeAuthorization != nil && len(cfg.WorkflowDefs) != 0 {
		return fmt.Errorf("%w: scope authorization does not support composite workflows", vmcp.ErrInvalidConfig)
	}
	return nil
}

// validateWorkflowDefs validates each workflow definition, returning only the
// valid ones. It fails fast on the first invalid definition.
//
// Relocated from server.New (server.go:1211); the legacy path keeps its own copy
// until server.New is reduced to a wrapper (Phase 3, #5432/#5445).
func validateWorkflowDefs(
	validator composer.Composer,
	workflowDefs map[string]*composer.WorkflowDefinition,
) (map[string]*composer.WorkflowDefinition, error) {
	if len(workflowDefs) == 0 {
		// Nil-when-empty, mirroring legacy server.New; all readers guard for it
		// (advertisedTools' len check and the c.workflowDefs[name] lookup).
		return nil, nil
	}

	validDefs := make(map[string]*composer.WorkflowDefinition, len(workflowDefs))
	for name, def := range workflowDefs {
		if err := validator.ValidateWorkflow(context.Background(), def); err != nil {
			return nil, fmt.Errorf("invalid workflow definition %q: %w", name, err)
		}
		validDefs[name] = def
	}
	slog.Info("loaded valid composite tool workflows", "count", len(validDefs))
	return validDefs, nil
}

// workflowsRequireElicitation reports whether any workflow definition contains an
// elicitation step, directly or as a forEach inner step. New uses it to enforce
// that a non-nil Elicitation is supplied whenever a workflow could request it.
func workflowsRequireElicitation(defs map[string]*composer.WorkflowDefinition) bool {
	for _, def := range defs {
		for i := range def.Steps {
			step := &def.Steps[i]
			if step.Type == composer.StepTypeElicitation {
				return true
			}
			if step.Type == composer.StepTypeForEach && step.InnerStep != nil &&
				step.InnerStep.Type == composer.StepTypeElicitation {
				return true
			}
		}
	}
	return false
}

// filterHealthyBackends filters backends to only include those that are healthy
// or degraded. Backends that are unhealthy, unknown, or unauthenticated are
// excluded from capability aggregation to prevent exposing tools from
// unavailable backends.
//
// Health status filtering:
//   - healthy: included (fully operational)
//   - degraded: included (slow but working)
//   - empty/zero-value: included (assume healthy when health monitoring is disabled)
//   - unhealthy: excluded (not responding, circuit breaker may be open)
//   - unknown: excluded (status not yet determined)
//   - unauthenticated: excluded (misconfiguration: backend requires auth but none configured)
//
// When healthStatusProvider is provided, the current health status from the
// health monitor is used (respects circuit breaker state). When nil, falls back
// to the initial health status from the backend registry.
//
// This filtering previously had a second copy in the discovery middleware on the
// legacy server.New path. That path and its copy were removed in Phase 3 (#5445),
// so this is now the single source of truth for backend health filtering.
func filterHealthyBackends(backends []vmcp.Backend, healthStatusProvider health.StatusProvider) []vmcp.Backend {
	if len(backends) == 0 {
		return backends
	}

	healthy := make([]vmcp.Backend, 0, len(backends))
	excluded := 0

	for i := range backends {
		backend := &backends[i]

		// Get current health status from health monitor if available so the
		// circuit breaker state is respected during capability aggregation.
		var healthStatus vmcp.BackendHealthStatus
		if healthStatusProvider != nil {
			if status, exists := healthStatusProvider.QueryBackendStatus(backend.ID); exists {
				healthStatus = status
			} else {
				// Backend not tracked by health monitor - use registry status.
				healthStatus = backend.HealthStatus
			}
		} else {
			// Health monitoring disabled - use registry status.
			healthStatus = backend.HealthStatus
		}

		// Include healthy, degraded, and empty/zero-value (assume healthy) backends.
		// Explicitly exclude unhealthy, unknown, and unauthenticated backends.
		// The predicate is shared with session establishment's stricter
		// counterpart — see health.ShouldAdvertise / health.ShouldOpenSession —
		// and with the health monitor's change detection (Monitor.OnChange).
		if health.ShouldAdvertise(healthStatus) {
			healthy = append(healthy, *backend)
		} else {
			excluded++
			//nolint:gosec // G706: backend fields are internal, not user-controlled
			slog.Debug("excluding backend from capability aggregation due to health status",
				"backend_name", backend.Name,
				"backend_id", backend.ID,
				"health_status", healthStatus,
				"source", func() string {
					if healthStatusProvider != nil {
						return "health_monitor"
					}
					return "registry"
				}())
		}
	}

	if excluded > 0 {
		//nolint:gosec // G706: values are internal counts, not user-controlled
		slog.Debug("filtered backends for capability aggregation",
			"total_backends", len(backends),
			"healthy_backends", len(healthy),
			"excluded_backends", excluded)
	}

	return healthy
}
