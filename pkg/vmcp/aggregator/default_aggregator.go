// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/sync/errgroup"

	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

// defaultAggregator implements the Aggregator interface for capability aggregation.
// It queries backends in parallel, handles failures gracefully, and merges capabilities.
type defaultAggregator struct {
	backendClient    vmcp.BackendClient
	conflictResolver ConflictResolver
	toolConfigMap    map[string]*config.WorkloadToolConfig // Maps backend ID to tool config
	excludeAllTools  bool                                  // Global flag to exclude all tools
	// denyUnlisted advertises no tools from a backend absent from toolConfigMap
	// (config.DefaultToolVisibilityDeny). False — the default — preserves the
	// advertise-everything behavior predating the setting.
	denyUnlisted bool
	// promptNaming controls how advertised prompt names are formed (see
	// resolvePromptConflicts). Derived from the aggregation config at
	// construction.
	promptNaming promptNaming
	tracer       trace.Tracer
	// signInName is non-nil when sign-in tools are enabled (WithSignInTools).
	signInName func(backendID string) string
	// strategy is the conflict strategy named in the aggregation config, empty
	// when none is configured.
	strategy vmcp.ConflictResolutionStrategy
	// reservedToolNames are tool names vMCP serves itself (WithReservedToolNames).
	// A backend tool resolved to one of them is dropped.
	reservedToolNames map[string]struct{}
}

// Option configures optional behavior of the default aggregator.
type Option func(*defaultAggregator)

// WithSignInTools makes the aggregator advertise a sign-in tool for each
// backend that is pending upstream authorization, and record the sign-in tool
// name of every aggregated backend in AggregatedCapabilities.SignInNames. It is
// meant for embedders; vMCP does not enable it itself. Without it, a pending
// backend contributes nothing to the view.
//
// name returns the sign-in tool name for a backend ID. A nil name selects the
// default: the aggregator's own prefix format applied to "sign_in" under the
// prefix strategy (for example github_sign_in), and "<backend ID>_sign_in"
// under the priority and manual strategies. An embedder that prefixes backend
// tools itself passes a function so its sign-in names stay consistent with
// that prefix.
//
// Every recorded sign-in name is reserved: a backend tool with the same
// advertised name is not listed or routed. AggregateCapabilities reserves the
// name of every backend in the current view, including one whose discovery
// failed in this round, so a stale client calling that name cannot reach
// another operation. A backend the health monitor filters out is not in the
// view, so its name is not reserved while it is unhealthy. An embedder that
// drives QueryAllCapabilities, ResolveConflicts and MergeCapabilities itself
// reserves only the backends that answered, because ResolveConflicts sees
// nothing else.
//
// When several backends map to the same name, none of them gets a sign-in tool
// or a SignInNames entry for it, but the name stays reserved. A name that is
// not 1-128 characters of letters, digits, underscore, dot and hyphen is
// skipped: its backend gets no sign-in tool and nothing is reserved.
func WithSignInTools(name func(backendID string) string) Option {
	return func(a *defaultAggregator) {
		signInName := name
		if signInName == nil {
			signInName = a.defaultSignInName
		}
		a.signInName = signInName
	}
}

// WithReservedToolNames reserves tool names that vMCP serves itself, such as
// the names of composite tools. A backend tool whose advertised name, after
// conflict resolution and overrides, is one of names is not listed or routed,
// under every conflict strategy, so the name always reaches vMCP's own tool.
// It is the same treatment a sign-in tool name gets (see WithSignInTools).
//
// Calling it more than once adds to the reserved set.
func WithReservedToolNames(names ...string) Option {
	return func(a *defaultAggregator) {
		if len(names) == 0 {
			return
		}
		if a.reservedToolNames == nil {
			a.reservedToolNames = make(map[string]struct{}, len(names))
		}
		for _, name := range names {
			a.reservedToolNames[name] = struct{}{}
		}
	}
}

// NewDefaultAggregator creates a new default aggregator implementation.
// conflictResolver handles tool name conflicts across backends.
// aggregationConfig specifies aggregation settings including tool filtering/overrides,
// excludeAllTools, and defaultToolVisibility.
// tracerProvider is used to create a tracer for distributed tracing (pass nil for no tracing).
// opts enable optional behavior such as WithSignInTools.
func NewDefaultAggregator(
	backendClient vmcp.BackendClient,
	conflictResolver ConflictResolver,
	aggregationConfig *config.AggregationConfig,
	tracerProvider trace.TracerProvider,
	opts ...Option,
) Aggregator {
	// Build tool config map for quick lookup by backend ID
	toolConfigMap := make(map[string]*config.WorkloadToolConfig)
	var excludeAllTools bool
	var denyUnlisted bool

	if aggregationConfig != nil {
		excludeAllTools = aggregationConfig.ExcludeAllTools
		// Only the explicit "deny" opts in; "" (unset) and "allow" both advertise,
		// so a config written before this setting existed is unaffected.
		denyUnlisted = aggregationConfig.DefaultToolVisibility == config.DefaultToolVisibilityDeny
		for _, wlConfig := range aggregationConfig.Tools {
			if wlConfig != nil {
				toolConfigMap[wlConfig.Workload] = wlConfig
			}
		}
	}

	// Create tracer from provider (use noop tracer if provider is nil)
	var tracer trace.Tracer
	if tracerProvider != nil {
		tracer = tracerProvider.Tracer("github.com/stacklok/toolhive/pkg/vmcp/aggregator")
	} else {
		tracer = noop.NewTracerProvider().Tracer("github.com/stacklok/toolhive/pkg/vmcp/aggregator")
	}

	agg := &defaultAggregator{
		backendClient:    backendClient,
		conflictResolver: conflictResolver,
		toolConfigMap:    toolConfigMap,
		excludeAllTools:  excludeAllTools,
		denyUnlisted:     denyUnlisted,
		promptNaming:     promptNamingFromConfig(aggregationConfig),
		tracer:           tracer,
	}
	if aggregationConfig != nil {
		agg.strategy = aggregationConfig.ConflictResolution
	}
	for _, opt := range opts {
		opt(agg)
	}
	return agg
}

// QueryCapabilities queries a single backend for its MCP capabilities.
// Returns the raw capabilities (tools, resources, prompts) from the backend.
func (a *defaultAggregator) QueryCapabilities(ctx context.Context, backend vmcp.Backend) (_ *BackendCapabilities, retErr error) {
	ctx, span := a.tracer.Start(ctx, "aggregator.QueryCapabilities",
		trace.WithAttributes(
			attribute.String("backend.id", backend.ID),
		),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()

	slog.Debug("querying capabilities from backend", "backend", backend.ID)

	// Create a BackendTarget from the Backend
	// Use BackendToTarget helper to ensure all fields (including auth) are copied
	target := vmcp.BackendToTarget(&backend)

	// Query capabilities using the backend client
	capabilities, err := a.backendClient.ListCapabilities(ctx, target)
	if err != nil {
		var dar *authtypes.DelegatedAuthRequiredError
		if errors.As(vmcp.DelegatedCredentialFailure(err), &dar) && dar != nil {
			slog.Debug("backend pending upstream authorization",
				"backend", backend.ID, "provider", dar.Provider)
			span.SetAttributes(attribute.Bool("backend.pending", true))
			return &BackendCapabilities{BackendID: backend.ID, Pending: dar}, nil
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrBackendQueryFailed, backend.ID, err)
	}

	// Apply per-backend tool overrides (before conflict resolution)
	// NOTE: ExcludeAll and Filter are NOT applied here. This is intentional -
	// we need all tools in the routing table so composite tools can call backend
	// tools. ExcludeAll and Filter are applied in MergeCapabilities (via
	// shouldAdvertiseTool) to control which tools are advertised to MCP clients.
	processedTools := processBackendTools(ctx, backend.ID, capabilities.Tools, a.toolConfigMap[backend.ID])

	// Convert to BackendCapabilities
	result := &BackendCapabilities{
		BackendID:         backend.ID,
		Tools:             processedTools,
		Resources:         capabilities.Resources,
		ResourceTemplates: capabilities.ResourceTemplates,
		Prompts:           capabilities.Prompts,
		SupportsLogging:   capabilities.SupportsLogging,
		SupportsSampling:  capabilities.SupportsSampling,
		UnavailableLists:  capabilities.UnavailableLists,
	}

	span.SetAttributes(
		attribute.Int("tools.count", len(result.Tools)),
		attribute.Int("resources.count", len(result.Resources)),
		attribute.Int("prompts.count", len(result.Prompts)),
	)

	slog.Debug("backend capabilities queried",
		"backend", backend.ID, "tools", len(result.Tools), "resources", len(result.Resources), "prompts", len(result.Prompts))

	return result, nil
}

// QueryAllCapabilities queries all backends for their capabilities in parallel.
// Handles backend failures gracefully (logs and continues with remaining backends).
func (a *defaultAggregator) QueryAllCapabilities(
	ctx context.Context,
	backends []vmcp.Backend,
) (_ map[string]*BackendCapabilities, retErr error) {
	ctx, span := a.tracer.Start(ctx, "aggregator.QueryAllCapabilities",
		trace.WithAttributes(
			attribute.Int("backends.count", len(backends)),
		),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()

	slog.Info("querying capabilities from backends", "count", len(backends))

	// Use errgroup for parallel queries with context cancellation
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(10) // Limit concurrent queries to avoid overwhelming backends

	// Thread-safe map for results
	var mu sync.Mutex
	capabilities := make(map[string]*BackendCapabilities)

	// Query each backend in parallel
	for _, backend := range backends {
		backend := backend // Capture loop variable
		g.Go(func() error {
			caps, err := a.QueryCapabilities(ctx, backend)
			if err != nil {
				// Log the error but continue with other backends
				slog.Warn("failed to query backend", "backend", backend.ID, "error", err)
				return nil // Don't fail the entire operation
			}

			// Store result safely
			mu.Lock()
			capabilities[backend.ID] = caps
			mu.Unlock()

			return nil
		})
	}

	// Wait for all queries to complete
	if err := g.Wait(); err != nil {
		return nil, fmt.Errorf("capability queries failed: %w", err)
	}

	if len(capabilities) == 0 {
		return nil, ErrNoBackendCapabilities
	}

	pending := len(pendingBackends(capabilities))
	successful := len(capabilities) - pending
	span.SetAttributes(
		attribute.Int("successful.backends", successful),
		attribute.Int("pending.backends", pending),
	)

	a.warnUnmatchedToolConfigs(backends)

	slog.Info("successfully queried backends",
		"successful", successful, "pending", pending, "total", len(backends))
	return capabilities, nil
}

// warnUnmatchedToolConfigs logs a Tools entry naming a workload that no backend
// in the group provides — almost always a typo in tools[].workload.
//
// Under DefaultToolVisibilityAllow a typo is nearly harmless: the entry matches
// nothing, so no filter is applied and the real backend keeps advertising. Under
// DefaultToolVisibilityDeny it inverts — the real backend has no matching entry, so
// it contributes NOTHING, and the only symptom is a short tools/list. The warning
// is what makes that debuggable, so it is loudest for deny.
func (a *defaultAggregator) warnUnmatchedToolConfigs(backends []vmcp.Backend) {
	for _, workload := range a.unmatchedToolConfigWorkloads(backends) {
		if a.denyUnlisted {
			slog.Warn("aggregation.tools entry matches no backend in the group; "+
				"under defaultToolVisibility=deny any backend it was meant to name contributes no tools",
				"workload", workload)
			continue
		}
		slog.Warn("aggregation.tools entry matches no backend in the group; its filter/overrides are not applied",
			"workload", workload)
	}
}

// unmatchedToolConfigWorkloads returns, sorted, the Tools entries naming a
// workload that no backend in the group provides. Split from the logging so the
// selection is testable without swapping the global logger.
func (a *defaultAggregator) unmatchedToolConfigWorkloads(backends []vmcp.Backend) []string {
	if len(a.toolConfigMap) == 0 {
		return nil
	}

	present := make(map[string]struct{}, len(backends))
	for _, b := range backends {
		present[b.ID] = struct{}{}
	}

	var unmatched []string
	for workload := range a.toolConfigMap {
		if _, ok := present[workload]; !ok {
			unmatched = append(unmatched, workload)
		}
	}
	sort.Strings(unmatched)
	return unmatched
}

// ResolveConflicts applies conflict resolution strategy to handle
// duplicate capability names across backends.
func (a *defaultAggregator) ResolveConflicts(
	ctx context.Context,
	capabilities map[string]*BackendCapabilities,
) (*ResolvedCapabilities, error) {
	return a.resolveConflicts(ctx, capabilities, slices.Sorted(maps.Keys(capabilities)))
}

// resolveConflicts is ResolveConflicts with the IDs of every backend in the
// view, answered or not, whose sign-in names it reserves when sign-in tools
// are on. A backend in capabilities is always included.
func (a *defaultAggregator) resolveConflicts(
	ctx context.Context,
	capabilities map[string]*BackendCapabilities,
	configuredIDs []string,
) (_ *ResolvedCapabilities, retErr error) {
	ctx, span := a.tracer.Start(ctx, "aggregator.ResolveConflicts",
		trace.WithAttributes(
			attribute.Int("backends.count", len(capabilities)),
		),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()

	slog.Debug("resolving conflicts across backends", "count", len(capabilities))

	// Group tools by backend for conflict resolution
	toolsByBackend := make(map[string][]vmcp.Tool)
	for backendID, caps := range capabilities {
		toolsByBackend[backendID] = caps.Tools
	}

	// Use the configured conflict resolver to resolve tool conflicts
	var resolvedTools map[string]*ResolvedTool
	var err error

	if a.conflictResolver != nil {
		resolvedTools, err = a.conflictResolver.ResolveToolConflicts(ctx, toolsByBackend)
		if err != nil {
			return nil, fmt.Errorf("conflict resolution failed: %w", err)
		}
	} else {
		// Fallback: no conflict resolution (first wins in sorted backend
		// order, so the winner is deterministic; log warnings)
		slog.Warn("no conflict resolver configured, using fallback (first wins)")
		resolvedTools = make(map[string]*ResolvedTool)
		for _, backendID := range slices.Sorted(maps.Keys(toolsByBackend)) {
			for _, tool := range toolsByBackend[backendID] {
				if existing, exists := resolvedTools[tool.Name]; exists {
					slog.Warn("tool name conflict, keeping first",
						"tool", tool.Name, "existing_backend", existing.BackendID, "conflicting_backend", backendID)
					continue
				}
				resolvedTools[tool.Name] = &ResolvedTool{
					ResolvedName: tool.Name,
					OriginalName: tool.Name,
					Title:        tool.Title,
					Description:  tool.Description,
					InputSchema:  tool.InputSchema,
					OutputSchema: tool.OutputSchema,
					Annotations:  tool.Annotations,
					BackendID:    backendID,
				}
			}
		}
	}

	a.dropReservedTools(ctx, resolvedTools)

	// Build resolved capabilities
	resolved := &ResolvedCapabilities{
		Tools: resolvedTools,
	}
	resolved.Pending = pendingBackends(capabilities)
	if a.signInName != nil {
		if resolved.Tools == nil {
			resolved.Tools = make(map[string]*ResolvedTool)
		}
		resolved.SignInNames = a.addSignInTools(ctx, resolved.Tools, capabilities, configuredIDs)
	}

	// Resolve conflicts for resources, resource templates, and prompts.
	// Backends are iterated in sorted-ID order so that collision outcomes are
	// deterministic across runs (map iteration order is not). See
	// capability_conflicts.go for the per-type policies.
	backendIDs := slices.Sorted(maps.Keys(capabilities))
	resolved.Resources = resolveResourceConflicts(backendIDs, capabilities)
	resolved.ResourceTemplates = resolveResourceTemplateConflicts(backendIDs, capabilities)
	resolved.Prompts = resolvePromptConflicts(a.promptNaming, backendIDs, capabilities)

	for _, caps := range capabilities {
		// Aggregate logging/sampling support (OR logic - enabled if any backend supports)
		resolved.SupportsLogging = resolved.SupportsLogging || caps.SupportsLogging
		resolved.SupportsSampling = resolved.SupportsSampling || caps.SupportsSampling
	}

	span.SetAttributes(
		attribute.Int("resolved.tools", len(resolved.Tools)),
		attribute.Int("resolved.resources", len(resolved.Resources)),
		attribute.Int("resolved.prompts", len(resolved.Prompts)),
	)

	slog.Debug("resolved capabilities",
		"tools", len(resolved.Tools), "resources", len(resolved.Resources), "prompts", len(resolved.Prompts))

	return resolved, nil
}

// MergeCapabilities creates the final unified capability view and routing table.
// Uses the backend registry to populate full BackendTarget information for routing.
func (a *defaultAggregator) MergeCapabilities(
	ctx context.Context,
	resolved *ResolvedCapabilities,
	registry vmcp.BackendRegistry,
) (_ *AggregatedCapabilities, retErr error) {
	ctx, span := a.tracer.Start(ctx, "aggregator.MergeCapabilities",
		trace.WithAttributes(
			attribute.Int("resolved.tools", len(resolved.Tools)),
			attribute.Int("resolved.resources", len(resolved.Resources)),
			attribute.Int("resolved.prompts", len(resolved.Prompts)),
		),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()

	slog.Debug("merging capabilities into final view")

	// Create routing table
	routingTable := &vmcp.RoutingTable{
		Tools:             make(map[string]*vmcp.BackendTarget),
		Resources:         make(map[string]*vmcp.BackendTarget),
		ResourceTemplates: make(map[string]*vmcp.BackendTarget),
		Prompts:           make(map[string]*vmcp.BackendTarget),
	}

	// Convert resolved tools to final vmcp.Tool format
	// The routing table gets ALL tools (for composite tool routing)
	// The advertised tools list only gets non-excluded/non-filtered tools (for MCP clients)
	tools := make([]vmcp.Tool, 0, len(resolved.Tools))
	for _, resolvedTool := range resolved.Tools {
		// Check if this tool should be excluded from the advertised list
		// ExcludeAll and Filter only affect advertising, not routing
		// The sign-in tool is vMCP's own tool, not a backend tool: the filters exist to
		// hide backend tools, and hiding it would leave the user unable to connect.
		isSignIn := resolvedTool.SignIn != nil
		shouldAdvertise := isSignIn || a.shouldAdvertiseTool(resolvedTool.BackendID, resolvedTool.OriginalName)

		if shouldAdvertise {
			tools = append(tools, vmcp.Tool{
				Name:         resolvedTool.ResolvedName,
				Title:        resolvedTool.Title,
				Description:  resolvedTool.Description,
				InputSchema:  resolvedTool.InputSchema,
				OutputSchema: resolvedTool.OutputSchema,
				Annotations:  resolvedTool.Annotations,
				BackendID:    resolvedTool.BackendID,
				SignIn:       resolvedTool.SignIn,
			})
		}

		// The sign-in tool stays out of the routing table: a composite step that routes
		// through it would dispatch the call to the backend, skipping the core's sign-in
		// answer, and would count as an accessible step.
		if isSignIn {
			continue
		}

		originalCapabilityName := actualBackendCapabilityName(a.toolConfigMap, resolvedTool.BackendID, resolvedTool.OriginalName)

		// ALWAYS add to routing table (for composite tools to call excluded backend tools)
		// Look up full backend information from registry
		backend := registry.Get(ctx, resolvedTool.BackendID)
		if backend == nil {
			slog.Warn("backend not found in registry for tool, creating minimal target",
				"backend", resolvedTool.BackendID, "tool", resolvedTool.ResolvedName)
			routingTable.Tools[resolvedTool.ResolvedName] = &vmcp.BackendTarget{
				WorkloadID:             resolvedTool.BackendID,
				OriginalCapabilityName: originalCapabilityName,
			}
		} else {
			// Use the backendToTarget helper from registry package
			target := vmcp.BackendToTarget(backend)
			// Store the actual backend capability name for forwarding to backend.
			// resolvedTool.OriginalName is the post-override name; reverse the override
			// to get the name the backend itself uses.
			target.OriginalCapabilityName = originalCapabilityName
			routingTable.Tools[resolvedTool.ResolvedName] = target
		}
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})

	// Add resources, resource templates, and prompts to the routing table.
	// ResolveConflicts is the enforcement point that makes their identities
	// unique (see the capability_conflicts.go header), but Merge is
	// independently callable, so as defence in depth each merge helper keeps
	// a duplicate out of both the routing table and the advertised list
	// (first wins, loudly) rather than silently overwriting the earlier
	// routing entry.
	resources := mergeResources(ctx, resolved.Resources, registry, routingTable)
	templates := mergeResourceTemplates(ctx, resolved.ResourceTemplates, registry, routingTable)
	prompts := mergePrompts(ctx, resolved.Prompts, registry, routingTable)

	// Determine conflict strategy used
	conflictStrategy := vmcp.ConflictStrategyPrefix // Default
	if len(resolved.Tools) > 0 {
		// Get strategy from first tool (all tools use same strategy)
		for _, tool := range resolved.Tools {
			conflictStrategy = tool.ConflictResolutionApplied
			break
		}
	}

	// Create final aggregated view. The advertised lists are the ones built
	// alongside the routing tables above, so advertising and routing always
	// agree on which entry owns a duplicated identity.
	aggregated := &AggregatedCapabilities{
		SignInNames:       resolved.SignInNames,
		Pending:           resolved.Pending,
		Tools:             tools,
		Resources:         resources,
		ResourceTemplates: templates,
		Prompts:           prompts,
		SupportsLogging:   resolved.SupportsLogging,
		SupportsSampling:  resolved.SupportsSampling,
		RoutingTable:      routingTable,
		Metadata: &AggregationMetadata{
			BackendCount:          0, // Will be set by caller
			ToolCount:             len(tools),
			ResourceCount:         len(resources),
			ResourceTemplateCount: len(templates),
			PromptCount:           len(prompts),
			ConflictStrategy:      conflictStrategy,
		},
	}

	span.SetAttributes(
		attribute.Int("aggregated.tools", aggregated.Metadata.ToolCount),
		attribute.Int("aggregated.resources", aggregated.Metadata.ResourceCount),
		attribute.Int("aggregated.prompts", aggregated.Metadata.PromptCount),
		attribute.String("conflict.strategy", string(aggregated.Metadata.ConflictStrategy)),
	)

	slog.Info("merged capabilities",
		"tools", aggregated.Metadata.ToolCount,
		"resources", aggregated.Metadata.ResourceCount,
		"prompts", aggregated.Metadata.PromptCount)

	return aggregated, nil
}

// signInToolName is the backend-side name of the sign-in tool.
const signInToolName = "sign_in"

// defaultSignInName names the sign-in tool for a backend. Only the prefix
// strategy prefixes tool names with the configured format; the others leave
// names bare, so the backend ID is the only disambiguator available.
func (a *defaultAggregator) defaultSignInName(backendID string) string {
	if a.strategy == vmcp.ConflictStrategyPrefix {
		return applyPrefixFormat(a.promptNaming.prefixFormat, backendID, signInToolName)
	}
	return backendID + "_" + signInToolName
}

// addSignInTools reserves the sign-in name of every backend in the view (the
// configured IDs and the ones in capabilities), drops any backend tool that
// carries a reserved name, and adds a sign-in tool for each pending backend. It
// returns the backend ID to sign-in name map.
//
// A name that two or more backends share is still reserved, but none of them
// gets a sign-in tool or a map entry for it. A name that is not valid (see
// validSignInName) is skipped: nothing is reserved or listed for it. Both are
// logged at DEBUG because views with a pending backend are rebuilt on every
// request.
//
// It runs after the conflict resolver so that two pending backends cannot
// collide on a shared name inside the resolver (an error under manual, a
// single survivor under priority).
func (a *defaultAggregator) addSignInTools(
	ctx context.Context,
	tools map[string]*ResolvedTool,
	capabilities map[string]*BackendCapabilities,
	configuredIDs []string,
) map[string]string {
	idSet := make(map[string]struct{}, len(configuredIDs)+len(capabilities))
	for _, id := range configuredIDs {
		idSet[id] = struct{}{}
	}
	for id := range capabilities {
		idSet[id] = struct{}{}
	}
	backendIDs := slices.Sorted(maps.Keys(idSet))

	backendsByName := make(map[string][]string, len(backendIDs))
	for _, id := range backendIDs {
		name := a.signInName(id)
		if !validSignInName(name) {
			slog.DebugContext(ctx, "backend has no sign-in tool: its sign-in tool name is not valid",
				"backend", id, "tool", name)
			continue
		}
		backendsByName[name] = append(backendsByName[name], id)
	}
	names := make(map[string]string, len(backendIDs))
	for name, ids := range backendsByName {
		if len(ids) > 1 {
			slog.DebugContext(ctx, "no backend gets a sign-in tool: they share one sign-in tool name",
				"tool", name, "backends", ids)
			continue
		}
		names[ids[0]] = name
	}

	for key, tool := range tools {
		if ids, reserved := backendsByName[tool.ResolvedName]; reserved {
			slog.DebugContext(ctx, "dropping tool whose name is reserved for a sign-in tool",
				"tool", tool.ResolvedName, "backend", tool.BackendID, "reserved_for", ids)
			delete(tools, key)
		}
	}

	strategy := a.strategy
	if strategy == "" {
		strategy = vmcp.ConflictStrategyPrefix
	}
	for _, id := range backendIDs {
		name, ok := names[id]
		caps := capabilities[id]
		if !ok || caps == nil || caps.Pending == nil {
			continue
		}
		tools[name] = &ResolvedTool{
			ResolvedName: name,
			OriginalName: signInToolName,
			Title:        "Connect " + id,
			Description: fmt.Sprintf("The %s server needs you to connect your account before its tools can be used. "+
				"Call this tool to connect it; after you connect, list tools again.", id),
			InputSchema:               map[string]any{"type": "object", "additionalProperties": false},
			BackendID:                 id,
			ConflictResolutionApplied: strategy,
			SignIn:                    &vmcp.SignInMarker{Server: id, Provider: caps.Pending.Provider},
		}
	}
	return names
}

// dropReservedTools removes every backend tool whose resolved name is reserved
// by WithReservedToolNames. It runs after the conflict resolver, so a reserved
// name is kept free whichever strategy produced it. Like a tool dropped for a
// sign-in name, it is logged at DEBUG because views are rebuilt often.
func (a *defaultAggregator) dropReservedTools(ctx context.Context, tools map[string]*ResolvedTool) {
	if len(a.reservedToolNames) == 0 {
		return
	}
	for key, tool := range tools {
		if _, reserved := a.reservedToolNames[tool.ResolvedName]; reserved {
			slog.DebugContext(ctx, "dropping backend tool whose name is reserved for a vMCP tool",
				"tool", tool.ResolvedName, "backend", tool.BackendID)
			delete(tools, key)
		}
	}
}

// validSignInName reports whether name is 1-128 characters of letters, digits,
// underscore, dot and hyphen, the tool name form the MCP specification allows.
func validSignInName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
		default:
			return false
		}
	}
	return true
}

// unavailableLists maps each queried backend that reported a transiently
// unavailable list to those lists, or returns nil when none did.
func unavailableLists(capabilities map[string]*BackendCapabilities) map[string][]string {
	var out map[string][]string
	for id, caps := range capabilities {
		if len(caps.UnavailableLists) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string][]string)
		}
		out[id] = slices.Clone(caps.UnavailableLists)
	}
	return out
}

// pendingBackends maps each queried backend that is pending upstream
// authorization to its error, or returns nil when none is.
func pendingBackends(capabilities map[string]*BackendCapabilities) map[string]*authtypes.DelegatedAuthRequiredError {
	var out map[string]*authtypes.DelegatedAuthRequiredError
	for id, caps := range capabilities {
		if caps.Pending == nil {
			continue
		}
		if out == nil {
			out = make(map[string]*authtypes.DelegatedAuthRequiredError)
		}
		out[id] = caps.Pending
	}
	return out
}

// AggregateCapabilities is a convenience method that performs the full aggregation pipeline:
// 1. Create backend registry
// 2. Query all backends
// 3. Resolve conflicts
// 4. Merge into final view with full backend information
func (a *defaultAggregator) AggregateCapabilities(
	ctx context.Context,
	backends []vmcp.Backend,
) (_ *AggregatedCapabilities, retErr error) {
	ctx, span := a.tracer.Start(ctx, "aggregator.AggregateCapabilities",
		trace.WithAttributes(
			attribute.Int("backends.count", len(backends)),
		),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()

	slog.Info("starting capability aggregation", "backends", len(backends))

	// Step 1: Create registry from discovered backends
	registry := vmcp.NewImmutableRegistry(backends)
	slog.Debug("created backend registry", "count", registry.Count())

	// Step 2: Query all backends
	capabilities, err := a.QueryAllCapabilities(ctx, backends)
	if err != nil {
		return nil, fmt.Errorf("failed to query backends: %w", err)
	}

	// Step 3: Resolve conflicts
	configuredIDs := make([]string, 0, len(backends))
	for _, b := range backends {
		configuredIDs = append(configuredIDs, b.ID)
	}
	resolved, err := a.resolveConflicts(ctx, capabilities, configuredIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve conflicts: %w", err)
	}

	// Step 4: Merge into final view with full backend information
	aggregated, err := a.MergeCapabilities(ctx, resolved, registry)
	if err != nil {
		return nil, fmt.Errorf("failed to merge capabilities: %w", err)
	}

	// Update metadata with backend count
	aggregated.Metadata.BackendCount = len(backends)
	aggregated.UnavailableLists = unavailableLists(capabilities)

	span.SetAttributes(
		attribute.Int("aggregated.backends", aggregated.Metadata.BackendCount),
		attribute.Int("aggregated.tools", aggregated.Metadata.ToolCount),
		attribute.Int("aggregated.resources", aggregated.Metadata.ResourceCount),
		attribute.Int("aggregated.prompts", aggregated.Metadata.PromptCount),
		attribute.String("conflict.strategy", string(aggregated.Metadata.ConflictStrategy)),
	)

	slog.Info("capability aggregation complete",
		"backends", aggregated.Metadata.BackendCount, "tools", aggregated.Metadata.ToolCount,
		"resources", aggregated.Metadata.ResourceCount, "prompts", aggregated.Metadata.PromptCount)

	return aggregated, nil
}

// mergeResources adds resources to the routing table (keyed by URI) and
// returns the advertised resource list. A URI already present in the routing
// table is dropped from both, with a warning (first wins), so advertising and
// routing always agree on which backend owns a URI.
func mergeResources(
	ctx context.Context,
	resolved []vmcp.Resource,
	registry vmcp.BackendRegistry,
	routingTable *vmcp.RoutingTable,
) []vmcp.Resource {
	resources := make([]vmcp.Resource, 0, len(resolved))
	for _, resource := range resolved {
		if existing, duplicate := routingTable.Resources[resource.URI]; duplicate {
			slog.Warn("duplicate resource URI in resolved capabilities, keeping first",
				"uri", resource.URI, "kept_backend", existing.WorkloadID, "dropped_backend", resource.BackendID)
			continue
		}
		resources = append(resources, resource)
		backend := registry.Get(ctx, resource.BackendID)
		if backend == nil {
			slog.Warn("backend not found in registry for resource, creating minimal target",
				"backend", resource.BackendID, "resource", resource.URI)
			routingTable.Resources[resource.URI] = &vmcp.BackendTarget{
				WorkloadID:             resource.BackendID,
				OriginalCapabilityName: resource.URI,
			}
		} else {
			target := vmcp.BackendToTarget(backend)
			// Store the original resource URI for forwarding to backend
			target.OriginalCapabilityName = resource.URI
			routingTable.Resources[resource.URI] = target
		}
	}
	return resources
}

// mergeResourceTemplates adds resource templates to the routing table (keyed
// by URI-template string) and returns the advertised template list.
// Pass-through, mirroring resources: no URI-template rewriting, and the same
// first-wins guard against duplicate template strings.
//
// OriginalCapabilityName is intentionally left empty. A resources/read routed
// via a template carries the client's CONCRETE, already-expanded URI (e.g.
// file:///logs/2025-01-01.txt); the backend performs its own template
// expansion, so that concrete URI must reach it verbatim. Setting
// OriginalCapabilityName to the template string would make
// GetBackendCapabilityName replace the concrete URI with the unexpanded
// template, and the backend would return unsubstituted content. vMCP does not
// rename templates, so no name translation is needed here.
func mergeResourceTemplates(
	ctx context.Context,
	resolved []vmcp.ResourceTemplate,
	registry vmcp.BackendRegistry,
	routingTable *vmcp.RoutingTable,
) []vmcp.ResourceTemplate {
	templates := make([]vmcp.ResourceTemplate, 0, len(resolved))
	for _, template := range resolved {
		if existing, duplicate := routingTable.ResourceTemplates[template.URITemplate]; duplicate {
			slog.Warn("duplicate resource template in resolved capabilities, keeping first",
				"resource_template", template.URITemplate,
				"kept_backend", existing.WorkloadID, "dropped_backend", template.BackendID)
			continue
		}
		templates = append(templates, template)
		backend := registry.Get(ctx, template.BackendID)
		if backend == nil {
			slog.Warn("backend not found in registry for resource template, creating minimal target",
				"backend", template.BackendID, "resource_template", template.URITemplate)
			routingTable.ResourceTemplates[template.URITemplate] = &vmcp.BackendTarget{
				WorkloadID: template.BackendID,
			}
		} else {
			routingTable.ResourceTemplates[template.URITemplate] = vmcp.BackendToTarget(backend)
		}
	}
	return templates
}

// mergePrompts adds prompts to the routing table, keyed by resolved
// (advertised) name, and returns the advertised prompt list, with the same
// first-wins guard against duplicate resolved names.
func mergePrompts(
	ctx context.Context,
	resolved []ResolvedPrompt,
	registry vmcp.BackendRegistry,
	routingTable *vmcp.RoutingTable,
) []vmcp.Prompt {
	prompts := make([]vmcp.Prompt, 0, len(resolved))
	for _, prompt := range resolved {
		if existing, duplicate := routingTable.Prompts[prompt.Name]; duplicate {
			slog.Warn("duplicate prompt name in resolved capabilities, keeping first",
				"prompt", prompt.Name, "kept_backend", existing.WorkloadID, "dropped_backend", prompt.BackendID)
			continue
		}
		prompts = append(prompts, prompt.Prompt)
		backend := registry.Get(ctx, prompt.BackendID)
		if backend == nil {
			slog.Warn("backend not found in registry for prompt, creating minimal target",
				"backend", prompt.BackendID, "prompt", prompt.Name)
			routingTable.Prompts[prompt.Name] = &vmcp.BackendTarget{
				WorkloadID:             prompt.BackendID,
				OriginalCapabilityName: prompt.OriginalName,
			}
		} else {
			target := vmcp.BackendToTarget(backend)
			// Store the backend's own prompt name so prompts/get on a renamed
			// prompt forwards the name the backend actually knows.
			target.OriginalCapabilityName = prompt.OriginalName
			routingTable.Prompts[prompt.Name] = target
		}
	}
	return prompts
}

// actualBackendCapabilityName returns the real capability name the backend uses,
// reversing any per-backend override rename that processBackendTools may have applied.
//
// processBackendTools renames tools when WorkloadToolConfig.Overrides maps an original
// backend name to a user-visible name. The conflict resolvers receive the post-override
// name and store it as ResolvedTool.OriginalName. Setting OriginalCapabilityName to that
// value would forward the overridden (user-visible) name to the backend, which only knows
// the original name.
//
// Returns postOverrideName unchanged when no matching override is configured.
func actualBackendCapabilityName(toolConfigMap map[string]*config.WorkloadToolConfig, backendID, postOverrideName string) string {
	wlConfig, ok := toolConfigMap[backendID]
	if !ok || wlConfig == nil {
		return postOverrideName
	}
	for origName, override := range wlConfig.Overrides {
		if override != nil && override.Name == postOverrideName {
			return origName
		}
	}
	return postOverrideName
}

// shouldAdvertiseTool returns true if a tool from the given backend should be
// advertised to MCP clients (included in tools/list response).
//
// ExcludeAll, Filter, DefaultToolVisibility, and per-workload settings control
// advertising, not routing:
//   - Tools excluded via ExcludeAll are NOT advertised to MCP clients
//   - Tools not matching Filter are NOT advertised to MCP clients
//   - Under DefaultToolVisibility "deny", tools from a backend with no per-workload
//     config are NOT advertised to MCP clients
//   - BUT they ARE available in the routing table for composite tools to use
//
// This enables the use case where you want to hide raw backend tools from
// direct client access while still allowing curated composite workflows to use them.
//
// Parameters:
//   - backendID: The ID of the backend that owns the tool
//   - originalToolName: The original tool name (before overrides) for filter matching
func (a *defaultAggregator) shouldAdvertiseTool(backendID, originalToolName string) bool {
	// Global ExcludeAllTools takes precedence - excludes all tools from all backends
	if a.excludeAllTools {
		return false
	}

	// Check per-workload settings
	wlConfig, exists := a.toolConfigMap[backendID]
	if !exists {
		// No config for this backend. Under the default ("allow"), advertise the
		// tool; under "deny", withhold it so only backends named in the config
		// contribute tools. A backend WITH a config is opted in either way — its
		// own ExcludeAll/Filter decide below.
		return !a.denyUnlisted
	}

	// Check per-workload ExcludeAll setting
	if wlConfig.ExcludeAll {
		return false
	}

	// Check per-workload Filter setting
	// Filter is a positive list - if non-empty, only tools matching the filter are advertised
	if len(wlConfig.Filter) > 0 {
		for _, allowedTool := range wlConfig.Filter {
			if allowedTool == originalToolName {
				return true // Tool matches filter, advertise it
			}
		}
		// Tool doesn't match any filter entry, don't advertise
		return false
	}

	// No filter configured, advertise the tool
	return true
}
