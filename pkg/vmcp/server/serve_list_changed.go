// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/auth"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/headerforward"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
)

// This file holds the tools/resources/prompts list_changed propagation added
// by #5748 (tools) and extended by #5969 (resources/resource templates and
// prompts): a persistent backend connection observing
// notifications/tools/list_changed, notifications/resources/list_changed, or
// notifications/prompts/list_changed invalidates the shared capability cache
// and resyncs the affected session's advertised set for that capability kind,
// so a client that already initialized eventually sees the backend's change
// reflected in tools/list, resources/list, resources/templates/list, or
// prompts/list without reconnecting.
//
// Scope: additions AND removals propagate for tools; for resources/resource
// templates/prompts, only ADDITIONS propagate today — see the add-only caveat
// on resyncSessionResources/resyncSessionPrompts and
// docs/arch/10-virtual-mcp-architecture.md. Cross-pod session restore
// (RestoreSession) does not thread a sink at all (no live ClientSession to
// resync there).

// listChangedResyncWorker coalesces a session's list_changed resyncs for ONE
// capability kind (tools, resources, or prompts). buildListChangedSink builds
// one worker per (session, kind): a tools notification resyncing tools alone,
// without touching resources/prompts, matters because each capability's
// resync REPLACES that capability's session store, and re-deriving one kind
// must not force a redundant re-apply (and possible spurious downstream
// list_changed) of the others.
//
// The sink runs on the backend's receive-loop goroutine and must not block
// (vmcpsession.ListChangedSink contract), so trigger() only flips a dirty flag
// and, at most, starts ONE worker goroutine — it never does the resync inline
// and never spawns a goroutine per notification. At most one resync is ever in
// flight per (session, kind); notifications that arrive while one runs
// collapse into a single follow-up run. This bounds a misbehaving backend to
// O(1) concurrent resync work per (session, kind) regardless of how fast it
// emits notifications.
type listChangedResyncWorker struct {
	// run performs exactly one resync using the given (server-lifetime) context.
	// It is self-contained: liveness check, context reconstruction, and the
	// re-derive-and-replace of the session's advertised set for this worker's
	// capability kind (tools, resources, or prompts). purge is the coalesced
	// purge flag captured by the loop (see trigger).
	run func(ctx context.Context, purge bool)
	// baseCtx bounds every run to the server lifetime (cancelled on Stop) so a
	// late notification cannot start work that outlives the server.
	baseCtx context.Context
	// identity is the principal the session was registered for: the same value
	// run re-derives under, nil for an anonymous session. ResyncTools matches on
	// it to select sessions. It is shared with those runs and must be treated as
	// read-only.
	identity *auth.Identity

	mu      sync.Mutex
	running bool
	dirty   bool
	purge   bool
}

// trigger requests a resync. It is non-blocking and safe to call from the
// backend receive-loop goroutine: if a resync is already running it just marks
// the state dirty (coalescing), otherwise it starts the single worker goroutine.
//
// purge requests a capability-cache invalidation before the re-derivation. The
// backend-notification path passes true: a backend's content can change under
// an unchanged backend set, so the cached aggregation is stale under the SAME
// cache key and must be evicted. ResyncTools purges once for the whole fan-out
// and uses triggerAfterPurge, which differs only for a worker already running.
// The health-driven fan-out passes false: a
// health flip changes the health-filtered backend-ID set inside the cache key,
// and resyncSessionsOnBackendHealthChange already purges once per delivery
// before triggering — a per-run purge there would only evict the entry a
// sibling session's sweep just repopulated, forcing one full backend sweep per
// session where later same-identity sessions could share one. Coalesced
// triggers OR the flag, so a purge request is never lost.
func (w *listChangedResyncWorker) trigger(purge bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.purge = w.purge || purge
	if w.running {
		w.dirty = true
		return
	}
	w.running = true
	go w.loop()
}

// triggerAfterPurge is trigger for a caller that has already purged the shared
// capability cache once for a whole fan-out (ResyncTools). An idle worker starts
// with purge=false, so siblings share the one repopulated entry. A worker that is
// already running is different: its in-flight run began before the caller's purge
// and can finish after it, writing a pre-change aggregation back under the SAME
// cache key (a per-identity change does not alter the key, unlike a health flip).
// The queued follow-up must therefore purge again, so it re-derives from the
// backends instead of reading that stale entry.
func (w *listChangedResyncWorker) triggerAfterPurge() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		w.purge = true
		w.dirty = true
		return
	}
	w.running = true
	go w.loop()
}

// loop runs resyncs until no further notification arrived during the last run.
// It is the single worker goroutine started by trigger; it exits when idle so
// an idle session holds no goroutine. Each iteration consumes the coalesced
// purge flag, so a purge requested while a run is in flight is honored by the
// follow-up run.
func (w *listChangedResyncWorker) loop() {
	for {
		w.mu.Lock()
		purge := w.purge
		w.purge = false
		w.mu.Unlock()

		w.run(w.baseCtx, purge)

		w.mu.Lock()
		if !w.dirty {
			w.running = false
			w.mu.Unlock()
			return
		}
		w.dirty = false
		w.mu.Unlock()
	}
}

// buildListChangedSink returns the sink passed to
// SessionManager.CreateSession for a newly-registered session, plus the
// session's KindTools worker so registration can also register it for
// backend-health-driven fan-out (#5786, serve_health_resync.go) — health
// transitions reuse the exact same coalescing worker a backend tools
// list_changed notification drives. The returned sink runs on the backend
// receive-loop goroutine and only hands work off to a per-(session, kind)
// coalescing worker (see listChangedResyncWorker) — it never does the cache
// purge or backend re-aggregation inline.
//
// It builds one listChangedResyncWorker per ChangeKind (tools, resources,
// prompts) rather than a single shared worker: each worker's run closure
// resyncs only its own capability kind, so a tools notification cannot force a
// spurious re-apply (and possible downstream list_changed) of the session's
// resources/prompts overlay, and vice versa.
//
// Each worker closes over the SDK ClientSession, the session ID, and the
// caller's identity AND per-request forwarded headers captured AT
// REGISTRATION TIME (issue #5748, decision B1/Option 2). The async resync
// reconstructs a context carrying that identity + those headers before calling
// into the core, because the capability cache key and the outbound backend
// authentication are derived from the CONTEXT (auth.IdentityFromContext /
// headerforward.ForwardedHeadersFromContext — see
// pkg/vmcp/aggregator/caching_aggregator.go and pkg/vmcp/client), NOT from an
// explicit identity argument. Without this the resync would enumerate
// backends unauthenticated and could advertise metadata the principal's own
// credentials would not surface (or wrongly drop credential-gated
// tools/resources/prompts), while replacing the correctly-scoped registration
// set.
//
// Token-staleness risk: the captured identity is a snapshot. If its upstream
// tokens are refreshed after registration (see #5323), a resync's
// core.ListTools/ListResources/ListPrompts call authorizes/aggregates using
// the (possibly stale) captured tokens, not the live per-request ones. This
// only affects the accuracy of the asynchronous resync's own view — every
// live call still authenticates via the fresh per-request identity through
// enforceSessionBinding, so staleness here cannot grant a call that would
// otherwise be denied.
func (s *Server) buildListChangedSink(
	sessionID string, session server.ClientSession, identity *auth.Identity, forwardedHeaders map[string]string,
) (vmcpsession.ListChangedSink, *listChangedResyncWorker) {
	newWorker := func(kind vmcpsession.ChangeKind) *listChangedResyncWorker {
		return &listChangedResyncWorker{
			baseCtx:  s.resyncBaseCtx,
			identity: identity,
			run: func(ctx context.Context, purge bool) {
				s.runListChangedResync(ctx, sessionID, session, identity, forwardedHeaders, kind, purge)
			},
		}
	}
	workers := map[vmcpsession.ChangeKind]*listChangedResyncWorker{
		vmcpsession.KindTools:     newWorker(vmcpsession.KindTools),
		vmcpsession.KindResources: newWorker(vmcpsession.KindResources),
		vmcpsession.KindPrompts:   newWorker(vmcpsession.KindPrompts),
	}
	sink := func(_ context.Context, backendWorkloadID string, kind vmcpsession.ChangeKind) {
		worker, ok := workers[kind]
		if !ok {
			slog.Debug("ignoring list_changed notification of unknown kind",
				"session_id", sessionID, "backend_id", backendWorkloadID, "kind", kind)
			return
		}
		slog.Debug("backend reported list_changed; scheduling session resync",
			"session_id", sessionID, "backend_id", backendWorkloadID, "kind", kind)
		// purge: the backend's content changed under an unchanged backend set,
		// so the cached aggregation is stale under the same key (see trigger).
		worker.trigger(true)
	}
	return sink, workers[vmcpsession.KindTools]
}

// runListChangedResync performs one coalesced resync for a session, for the
// given capability kind. It runs on the worker goroutine (off the receive
// loop). Order matters:
//  1. Liveness guard — skip (and do no work) if the session was terminated, so
//     a storm of notifications for a dead session cannot drive re-aggregation.
//     The check must neither refresh the session TTL nor restore the session.
//  2. Reconstruct the registration-time request context (identity + forwarded
//     headers) atop the server-lifetime base context, so the cache key and
//     backend auth match a real request from this principal.
//  3. When purge is set (backend-notification path), invalidate the capability
//     cache so the re-derivation below re-sweeps the backend rather than
//     reading the stale entry cached under the unchanged key. Health-driven
//     runs pass purge=false — see listChangedResyncWorker.trigger.
//  4. Re-derive and REPLACE the session's advertised set for kind: KindTools
//     resyncs tools, KindResources resyncs both resources and resource
//     templates (MCP 2025-11-25 has no separate wire method for template
//     changes), and KindPrompts resyncs prompts.
func (s *Server) runListChangedResync(
	baseCtx context.Context,
	sessionID string,
	session server.ClientSession,
	identity *auth.Identity,
	forwardedHeaders map[string]string,
	kind vmcpsession.ChangeKind,
	purge bool,
) {
	// Liveness guard: if the session is gone (terminated/expired) there is
	// nothing to resync, and doing the work would waste a full backend sweep.
	// Also prune the session's health-driven fan-out registration (#5786).
	// The session manager's sweep normally does that first; this lazy prune
	// covers sessions the sweep never sees (see healthResyncRegistry).
	//
	// LookupOwner reads metadata only. GetMultiSession would refresh the
	// session TTL (cache hit) or restore the session (cache miss), so backend
	// health flaps and list_changed notifications would keep abandoned
	// sessions alive forever. Those sessions must be left to expire. A
	// placeholder yields an empty owner and no error; it is treated as live.
	if _, err := s.vmcpSessionMgr.LookupOwner(baseCtx, sessionID); err != nil {
		switch {
		case errors.Is(err, transportsession.ErrSessionNotFound):
			s.forgetSessionState(sessionID)
			slog.Debug("skipping list_changed resync for terminated session", "session_id", sessionID, "kind", kind)
		case baseCtx.Err() != nil:
			slog.Debug("skipping list_changed resync: server stopping", "session_id", sessionID, "kind", kind)
		default:
			// A storage failure says nothing about liveness, so keep the
			// registration; the next trigger retries.
			slog.Warn("skipping list_changed resync: session liveness check failed",
				"session_id", sessionID, "kind", kind, "error", err)
		}
		return
	}

	ctx := auth.WithIdentity(baseCtx, identity)
	if len(forwardedHeaders) > 0 {
		ctx = headerforward.WithForwardedHeaders(ctx, forwardedHeaders)
	}

	// Invalidate FIRST so the re-derivation below re-sweeps the backend instead
	// of re-reading the stale cached aggregation. The purge is global (all
	// identities, all kinds) — see InvalidateCapabilityCache — but coalescing
	// bounds it to at most once per resync burst per kind. Health-driven runs
	// skip it (purge=false): the fan-out purges once per delivery instead —
	// see listChangedResyncWorker.trigger.
	if purge {
		s.core.InvalidateCapabilityCache()
	}

	var err error
	switch kind {
	case vmcpsession.KindTools:
		err = s.resyncSessionTools(ctx, session, sessionID, identity)
	case vmcpsession.KindResources:
		err = s.resyncSessionResources(ctx, session, sessionID, identity)
	case vmcpsession.KindPrompts:
		err = s.resyncSessionPrompts(ctx, session, sessionID, identity)
	default:
		slog.Debug("skipping resync for unknown list_changed kind", "session_id", sessionID, "kind", kind)
		return
	}
	if err != nil {
		slog.Warn("failed to resync session after backend list_changed",
			"session_id", sessionID, "kind", kind, "error", err)
	}
}

// resyncSessionTools re-derives sessionID's advertised tool set from a SINGLE core
// aggregation (core.ListToolsWithPartial — the core, cache now cold, plus optimizer
// meta-tools when enabled). On a complete sweep it REPLACES the SDK session's tool
// store, so a tool the backend removed disappears rather than lingering. On a PARTIAL
// sweep (#6829) — a still-healthy backend that failed its live capability query
// mid-sweep is silently omitted from the re-derived set — it reconciles PER BACKEND
// (reconcileSessionToolsPerBackend): the tools of every backend that answered are
// replaced (additions AND removals propagate), while the previous tools of every
// backend that failed are kept, so a transient failure does not drop a backend's
// tools and a permanently-failing principal still sees removals from healthy
// backends. The partial bit and the tools come from the SAME aggregation, so a
// purge/TTL/last-writer-wins between two separate reads cannot make us check a
// complete sweep and then install a partial one.
//
// Optimizer mode is the exception: the session store holds only the
// find_tool/call_tool meta-tools (whose definitions are independent of the backend
// set) and the real tools live in the optimizer index, which is rebuilt from the FULL
// tool set — there is no per-backend merge for it. A partial sweep therefore leaves
// the index alone (only a complete sweep rebuilds it), matching the health-fan-out
// gate in resyncSessionsOnBackendHealthChange.
//
// ctx must already carry the resyncing principal's identity and forwarded headers
// (runListChangedResync builds it) so core.ListToolsWithPartial enumerates backends
// with the correct credentials and cache key.
func (s *Server) resyncSessionTools(
	ctx context.Context, session server.ClientSession, sessionID string, identity *auth.Identity,
) error {
	domainTools, failedBackends, err := s.core.ListToolsWithPartial(ctx, identity)
	if err != nil {
		return fmt.Errorf("resync session tools: core ListToolsWithPartial for session %s: %w", sessionID, err)
	}

	sessionWithTools, ok := session.(server.SessionWithTools)
	if !ok {
		return fmt.Errorf("resync session tools: session %s does not support per-session tools", sessionID)
	}

	if s.optimizerFactory != nil {
		if len(failedBackends) > 0 {
			slog.Debug("skipping session optimizer rebuild after partial backend sweep",
				"session_id", sessionID)
			return nil
		}
		sdkTools, err := s.adaptCoreTools(ctx, sessionID, domainTools)
		if err != nil {
			return err
		}
		sdkTools, err = s.optimizerSessionTools(ctx, sessionID, sdkTools)
		if err != nil {
			return fmt.Errorf("resync session tools: build session optimizer for session %s: %w", sessionID, err)
		}
		toolMap := make(map[string]server.ServerTool, len(sdkTools))
		for _, tool := range sdkTools {
			toolMap[tool.Tool.Name] = tool
		}
		sessionWithTools.SetSessionTools(toolMap)
		slog.Debug("resynced session optimizer tools after backend list_changed",
			"session_id", sessionID, "tool_count", len(sdkTools))
		return nil
	}

	sdkTools, err := s.adaptCoreTools(ctx, sessionID, domainTools)
	if err != nil {
		return err
	}

	if len(failedBackends) > 0 {
		return s.reconcileSessionToolsPerBackend(session, sessionID, domainTools, sdkTools, failedBackends)
	}

	toolMap := make(map[string]server.ServerTool, len(sdkTools))
	for _, tool := range sdkTools {
		toolMap[tool.Tool.Name] = tool
	}
	sessionWithTools.SetSessionTools(toolMap)
	s.recordSessionToolBackends(sessionID, toolBackends(domainTools))

	slog.Debug("resynced session tools after backend list_changed",
		"session_id", sessionID, "tool_count", len(sdkTools))
	return nil
}

// reconcileSessionToolsPerBackend applies a partial tools sweep per backend: the
// session's store ends up with the freshly-aggregated tools of every backend that
// answered (so additions AND removals propagate for healthy backends) plus the
// previous tools of every backend that failed (so a transient failure does not drop
// a backend's tools, and a permanently-failing principal still sees removals from
// healthy backends). The backend owning each tool is tracked by sessionToolBackends,
// written on registration and every resync.
func (s *Server) reconcileSessionToolsPerBackend(
	session server.ClientSession, sessionID string,
	domainTools []vmcp.Tool, sdkTools []server.ServerTool, failedBackends []string,
) error {
	sessionWithTools, ok := session.(server.SessionWithTools)
	if !ok {
		return fmt.Errorf("resync session tools: session %s does not support per-session tools", sessionID)
	}

	failed := make(map[string]struct{}, len(failedBackends))
	for _, id := range failedBackends {
		failed[id] = struct{}{}
	}

	freshBackend := toolBackends(domainTools)
	prevBackend := s.sessionToolBackendsFor(sessionID)
	existing := sessionWithTools.GetSessionTools()

	result := make(map[string]server.ServerTool, len(existing)+len(sdkTools))
	backendByName := make(map[string]string, len(existing)+len(sdkTools))

	// Backends that answered: their fresh tools replace whatever was there before.
	for _, tool := range sdkTools {
		result[tool.Tool.Name] = tool
		backendByName[tool.Tool.Name] = freshBackend[tool.Tool.Name]
	}
	// Backends that failed: keep their previous tools.
	for name, tool := range existing {
		if _, isFailed := failed[prevBackend[name]]; isFailed {
			result[name] = tool
			backendByName[name] = prevBackend[name]
		}
	}

	sessionWithTools.SetSessionTools(result)
	s.recordSessionToolBackends(sessionID, backendByName)

	slog.Debug("resynced session tools per backend after partial backend sweep",
		"session_id", sessionID, "tool_count", len(result), "failed_backends", len(failedBackends))
	return nil
}

// toolBackends returns a tool-name → backend-ID map for the given domain tools.
func toolBackends(domainTools []vmcp.Tool) map[string]string {
	m := make(map[string]string, len(domainTools))
	for _, t := range domainTools {
		m[t.Name] = t.BackendID
	}
	return m
}

// recordSessionToolBackends stores, for sessionID, the backend owning each advertised
// tool name, for per-backend reconcile on a later partial sweep.
func (s *Server) recordSessionToolBackends(sessionID string, m map[string]string) {
	s.sessionToolBackendsMu.Lock()
	defer s.sessionToolBackendsMu.Unlock()
	if s.sessionToolBackends == nil {
		s.sessionToolBackends = make(map[string]map[string]string)
	}
	s.sessionToolBackends[sessionID] = m
}

// sessionToolBackendsFor returns the backend owning each advertised tool name for
// sessionID, or nil when none has been recorded yet.
func (s *Server) sessionToolBackendsFor(sessionID string) map[string]string {
	s.sessionToolBackendsMu.Lock()
	defer s.sessionToolBackendsMu.Unlock()
	return s.sessionToolBackends[sessionID]
}

// removeSessionToolBackends drops the tracked backend map for a terminated session.
func (s *Server) removeSessionToolBackends(sessionID string) {
	s.sessionToolBackendsMu.Lock()
	defer s.sessionToolBackendsMu.Unlock()
	delete(s.sessionToolBackends, sessionID)
}

// forgetSessionState drops per-session state the Server keeps outside the
// session manager: the health-resync worker and the tool→backend map used
// for partial-sweep reconcile (#6829). Call it on every path that previously
// called only healthResync.remove, so a session that ends by HTTP DELETE or
// TTL expiry (or a sweep of a replica-terminated session) does not leak the
// map entry.
func (s *Server) forgetSessionState(sessionID string) {
	s.healthResync.remove(sessionID)
	s.removeSessionToolBackends(sessionID)
}

// resyncSessionResources re-derives sessionID's advertised resources AND resource
// templates from a SINGLE core aggregation (core.ListResourcesWithPartial) and, on a
// complete sweep, REPLACES the SDK session's resource and resource-template stores with
// them, mirroring resyncSessionTools. Both are re-derived together because MCP
// 2025-11-25 has no separate wire method for resource-template changes:
// notifications/resources/list_changed covers both. A partial sweep MERGES instead
// (see resyncSessionTools).
//
// ctx must already carry the resyncing principal's identity and forwarded headers
// (runListChangedResync builds it) so core.ListResourcesWithPartial enumerates
// backends with the correct credentials and cache key.
//
// Add-only removal limitation: unlike resyncSessionTools, replacing the overlay here
// propagates ADDITIONS but not REMOVALS. toolhive-core's mcpcompat per-session sync for
// resources/resource templates (syncSessionResources/syncSessionResourceTemplates) is
// add-only — unlike syncSessionTools, which also calls RemoveTools — so a
// backend-removed resource/template stays registered on the session's go-sdk server
// (listed until re-initialize) even though this overlay no longer contains it. The
// overlay itself IS replaced (not merged) here on a complete sweep, so when
// toolhive-core gains removal reconciliation (tracked follow-up:
// stacklok/toolhive-core#184), removals start propagating with no change needed in this
// function. Advertising listChanged:true stays honest — notifications ARE emitted on
// change (except that a pure removal which EMPTIES the overlay issues no Add* and
// therefore triggers no downstream list_changed, since go-sdk notifies only via
// Add*/RemoveTools); listChanged promises notification, not list minimization — but
// until that follow-up lands, a refetch after a pure removal returns a stale superset.
func (s *Server) resyncSessionResources(
	ctx context.Context, session server.ClientSession, sessionID string, identity *auth.Identity,
) error {
	domainResources, domainTemplates, failedBackends, err := s.core.ListResourcesWithPartial(ctx, identity)
	if err != nil {
		return fmt.Errorf("resync session resources: core ListResourcesWithPartial for session %s: %w", sessionID, err)
	}

	sessionWithResources, ok := session.(server.SessionWithResources)
	if !ok {
		return fmt.Errorf("resync session resources: session %s does not support per-session resources", sessionID)
	}

	resources := s.adaptCoreResources(ctx, sessionID, domainResources)
	if len(failedBackends) > 0 {
		// Merge on a partial sweep (see resyncSessionTools): keep the failed
		// backend's resources listed, defer removals.
		if err := setSessionResourcesDirect(session, resources); err != nil {
			return err
		}
	} else {
		resourceMap := make(map[string]server.ServerResource, len(resources))
		for _, res := range resources {
			resourceMap[res.Resource.URI] = res
		}
		sessionWithResources.SetSessionResources(resourceMap)
	}

	sessionWithTemplates, ok := session.(server.SessionWithResourceTemplates)
	if !ok {
		return fmt.Errorf(
			"resync session resource templates: session %s does not support per-session resource templates", sessionID)
	}

	templates := s.adaptCoreResourceTemplates(ctx, sessionID, domainTemplates)
	if len(failedBackends) > 0 {
		if err := setSessionResourceTemplatesDirect(session, templates); err != nil {
			return err
		}
	} else {
		templateMap := make(map[string]server.ServerResourceTemplate, len(templates))
		for _, tmpl := range templates {
			templateMap[tmpl.Template.URITemplate] = tmpl
		}
		sessionWithTemplates.SetSessionResourceTemplates(templateMap)
	}

	slog.Debug("resynced session resources after backend list_changed",
		"session_id", sessionID, "resource_count", len(resources), "resource_template_count", len(templates))
	return nil
}

// resyncSessionPrompts re-derives sessionID's advertised prompt set from a SINGLE core
// aggregation (core.ListPromptsWithPartial) and, on a complete sweep, REPLACES the SDK
// session's prompt store with it, mirroring resyncSessionTools. A partial sweep MERGES
// instead (see resyncSessionTools).
//
// ctx must already carry the resyncing principal's identity and forwarded headers
// (runListChangedResync builds it) so core.ListPromptsWithPartial enumerates backends
// with the correct credentials and cache key.
//
// Add-only removal limitation: as with resyncSessionResources, replacing the overlay
// here propagates ADDITIONS but not REMOVALS. toolhive-core's mcpcompat per-session
// sync for prompts (syncSessionPrompts) is add-only, so a backend-removed prompt stays
// registered on the session's go-sdk server (listed until re-initialize) even though
// this overlay no longer contains it. The overlay itself IS replaced (not merged) here
// on a complete sweep, so when toolhive-core gains removal reconciliation (tracked
// follow-up: stacklok/toolhive-core#184), removals start propagating with no change
// needed in this function. Advertising listChanged:true stays honest — notifications
// ARE emitted on change (except that a pure removal which EMPTIES the overlay issues
// no Add* and therefore triggers no downstream list_changed, since go-sdk notifies only
// via Add*/RemoveTools); listChanged promises notification, not list minimization — but
// until that follow-up lands, a refetch after a pure removal returns a stale superset.
func (s *Server) resyncSessionPrompts(
	ctx context.Context, session server.ClientSession, sessionID string, identity *auth.Identity,
) error {
	domainPrompts, failedBackends, err := s.core.ListPromptsWithPartial(ctx, identity)
	if err != nil {
		return fmt.Errorf("resync session prompts: core ListPromptsWithPartial for session %s: %w", sessionID, err)
	}

	sessionWithPrompts, ok := session.(server.SessionWithPrompts)
	if !ok {
		return fmt.Errorf("resync session prompts: session %s does not support per-session prompts", sessionID)
	}

	prompts := s.adaptCorePrompts(ctx, sessionID, domainPrompts)
	if len(failedBackends) > 0 {
		// Merge on a partial sweep (see resyncSessionTools): keep the failed
		// backend's prompts listed, defer removals.
		return setSessionPromptsDirect(session, prompts)
	}

	promptMap := make(map[string]server.ServerPrompt, len(prompts))
	for _, p := range prompts {
		promptMap[p.Prompt.Name] = p
	}
	sessionWithPrompts.SetSessionPrompts(promptMap)

	slog.Debug("resynced session prompts after backend list_changed",
		"session_id", sessionID, "prompt_count", len(prompts))
	return nil
}
