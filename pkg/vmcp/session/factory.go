// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:generate mockgen -destination=mocks/mock_factory.go -package=mocks github.com/stacklok/toolhive/pkg/vmcp/session MultiSessionFactory

package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/session/binding"
	"github.com/stacklok/toolhive/pkg/vmcp/session/internal/backend"
	"github.com/stacklok/toolhive/pkg/vmcp/session/internal/security"
	sessiontypes "github.com/stacklok/toolhive/pkg/vmcp/session/types"
)

const (
	defaultMaxBackendInitConcurrency = 10
	defaultBackendInitTimeout        = 30 * time.Second

	// MetadataKeyBackendIDs is the transport-session metadata key that holds
	// a comma-separated, sorted list of successfully-connected backend IDs.
	// The key is always written, even as an empty string for zero-backend
	// sessions. Key presence distinguishes an explicit zero-backend state from
	// absent/corrupted metadata in RestoreSession.
	MetadataKeyBackendIDs = "vmcp.backend.ids"

	// MetadataKeyBackendSessionPrefix is the key prefix for per-backend session IDs.
	// Full key: MetadataKeyBackendSessionPrefix + workloadID → backend_session_id.
	// Used by RestoreSession to reconnect backends with the correct session hint.
	MetadataKeyBackendSessionPrefix = "vmcp.backend.session."
)

// ParseBackendIDs decodes the MetadataKeyBackendIDs wire format — a
// comma-separated list of backend workload IDs — into a slice of trimmed,
// non-empty IDs, preserving order. It is the single decoder for that format
// (populateBackendMetadata is the matching encoder); callers that need set
// membership build a map from the result. An empty or whitespace-only input
// yields an empty slice.
func ParseBackendIDs(csv string) []string {
	parts := strings.Split(csv, ",")
	ids := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			ids = append(ids, t)
		}
	}
	return ids
}

// MultiSessionFactory creates new MultiSessions for connecting clients.
type MultiSessionFactory interface {
	// MakeSessionWithID creates a new MultiSession with a specific session ID.
	// This is used by SessionManager to create sessions using the SDK-assigned ID
	// rather than generating a new UUID internally.
	//
	// The id parameter must be non-empty and should be a valid MCP session ID
	// (visible ASCII characters, 0x21 to 0x7E per the MCP specification).
	//
	// Whether the session allows anonymous (nil) caller identity is derived
	// internally from identity via ShouldAllowAnonymous.
	//
	// All other behaviour (partial initialisation, bounded concurrency, etc.)
	// is identical to MakeSession.
	//
	// sink, when non-nil, is threaded to every backend connector for this
	// session and invoked (best-effort, on the backend receive-loop goroutine)
	// when a backend emits a notification consumed asynchronously — currently
	// only notifications/tools/list_changed (#5748). Pass nil to leave that
	// consumption disabled for this session.
	MakeSessionWithID(
		ctx context.Context,
		id string,
		identity *auth.Identity,
		backends []*vmcp.Backend,
		sink ListChangedSink,
	) (MultiSession, error)

	// RestoreSession reconstructs a live MultiSession from persisted metadata.
	// It reconnects to the backends whose IDs are listed in storedMetadata under
	// MetadataKeyBackendIDs, rebuilds the routing table, and reapplies the
	// session-binding decorator from the stored identity binding.
	//
	// Use this when the node-local session cache misses — for example after a
	// pod restart or when a request is routed to a different pod. It is more
	// expensive than a cache hit because it opens new backend connections.
	// Because MCP clients cannot be serialised, sticky sessions (session affinity
	// at the load balancer) minimise how often this path is taken.
	//
	// allBackends is the current backend list from the registry; RestoreSession
	// filters it to the subset originally included in this session.
	RestoreSession(
		ctx context.Context,
		id string,
		storedMetadata map[string]string,
		allBackends []*vmcp.Backend,
	) (MultiSession, error)
}

// backendConnector creates a connected, initialised backend Session for use
// within a single MultiSession. It is called once per backend that is not
// skipped as Modern (see initOneBackend) during MakeSession.
//
// The connector is responsible for:
//  1. Creating and starting the MCP client transport.
//  2. Running the MCP Initialize handshake.
//  3. Querying backend capabilities (tools, resources, prompts).
//
// sessionHint is the backend-assigned session ID from a prior connection (stored
// in Redis metadata). When non-empty the connector should send it as the
// Mcp-Session-Id hint during Initialize so the backend can resume rather than
// re-initialize. Pass an empty string for brand-new sessions.
//
// sink, when non-nil, is invoked (best-effort, possibly from a receive-loop
// goroutine) whenever this backend emits a notification the connector consumes
// asynchronously (currently only notifications/tools/list_changed). Pass nil to
// leave that consumption disabled; a connector that does not support it may
// ignore the parameter entirely. See backend.ListChangedSink.
//
// The returned backend.Session owns the underlying transport connection and
// must be closed when the session ends. The returned CapabilityList is used
// to populate the session's routing table and capability lists.
//
// On error the factory treats the failure as a partial failure: a warning is
// logged and the backend is excluded from the session — except when the
// backend's revision has meanwhile resolved to Modern, in which case
// initOneBackend logs at DEBUG instead (see initOneBackend's doc comment for
// why a Modern backend's session-establishment sequence fails there), and
// except when the session's own context has ended (the WithSessionInitTimeout
// deadline or caller cancellation), in which case makeBaseSession logs one line
// naming every backend that was cut off.
//
// The connector must honour ctx cancellation for the session-init deadline to
// take effect: a connector that ignores ctx keeps its goroutine, and therefore
// the session, waiting until it returns.
type backendConnector func(
	ctx context.Context,
	target *vmcp.BackendTarget,
	identity *auth.Identity,
	sessionHint string,
	sink backend.ListChangedSink,
) (backend.Session, *vmcp.CapabilityList, error)

// defaultMultiSessionFactory is the production MultiSessionFactory implementation.
type defaultMultiSessionFactory struct {
	connector              backendConnector
	maxConcurrency         int
	backendInitTimeout     time.Duration
	backendInitTimeoutSet  bool
	sessionInitTimeout     time.Duration
	revisionLookup         func(workloadID string) (mcpparser.Revision, bool)
	requestTimeoutResolver func(workloadID string) time.Duration
	listChangedAllowed     func(workloadID string) bool
	dialControlResolver    func(workloadID string) func(network, address string, c syscall.RawConn) error
}

// MultiSessionFactoryOption configures a defaultMultiSessionFactory.
type MultiSessionFactoryOption func(*defaultMultiSessionFactory)

// WithMaxBackendInitConcurrency sets the maximum number of backends that are
// initialised concurrently during MakeSession. Defaults to 10.
func WithMaxBackendInitConcurrency(n int) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		if n > 0 {
			f.maxConcurrency = n
		}
	}
}

// WithBackendInitTimeout sets the per-backend timeout during MakeSession.
// Defaults to 30 s.
//
// An explicit value is authoritative: unlike the default, it is not extended by
// a longer WithRequestTimeoutResolver result. Lower it when a backend can stall
// the handshake rather than answering or failing promptly, so each backend
// fails fast instead of outliving the client's own connect timeout.
//
// It bounds each backend individually, not the session as a whole: backends
// are initialised at most WithMaxBackendInitConcurrency at a time, so more
// stalling backends than that queue up and the total can exceed this value.
// Use WithSessionInitTimeout to bound the whole fan-out; when both are set, a
// backend gets whichever deadline comes first.
func WithBackendInitTimeout(d time.Duration) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		if d > 0 {
			f.backendInitTimeout = d
			f.backendInitTimeoutSet = true
		}
	}
}

// WithSessionInitTimeout caps the whole backend fan-out performed when a
// session is created (MakeSessionWithID) or restored (RestoreSession). A
// non-positive value disables the cap, which is the default: the fan-out then
// runs until every backend has finished or hit its own WithBackendInitTimeout.
//
// When the deadline passes, backends still queued for a concurrency slot are
// never started, in-flight ones have their context cancelled, and the session
// is assembled from the backends that finished in time (best-effort). A
// restored session records only the backends it reconnected, so a backend cut
// off during RestoreSession is dropped from that session for good.
//
// What it does not bound: the capability aggregation the caller runs after the
// factory returns, and connectors that ignore context cancellation — the cap
// is only as firm as each connector's ctx handling.
func WithSessionInitTimeout(d time.Duration) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		f.sessionInitTimeout = max(d, 0)
	}
}

// WithRequestTimeoutResolver configures the timeout used for individual
// backend operations. The resolver receives a backend workload ID and may
// return a workload-specific duration. A nil resolver, or a non-positive
// result, preserves the historical 30-second default.
//
// The resolver may be called concurrently and must therefore be safe for
// concurrent use. A workload timeout longer than the DEFAULT initialization
// timeout also extends that workload's initialization deadline; the shorter
// configured value never reduces the default allowance. It does not extend an
// explicit WithBackendInitTimeout, which is a deliberate cap.
func WithRequestTimeoutResolver(resolver func(workloadID string) time.Duration) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		if resolver != nil {
			f.requestTimeoutResolver = resolver
		}
	}
}

// WithListChangedFilter decides, per backend, whether this factory subscribes
// to that backend's list_changed notifications. Returning false drops the sink
// for that backend only, which is what stops the connector opening a standalone
// notification stream against it.
//
// The point is to make session init independent of a stream some backends never
// service. The connector already treats a nil sink as "do not subscribe", but
// the server supplies a sink for every session, so that path was unreachable in
// production: a backend that accepts the subscribe and then never answers it
// stalls the handshake for the whole init allowance, and clients with their own
// connect timeout give up first. Excluding such a backend costs it live
// list_changed propagation and nothing else; its tools are still aggregated and
// callable, and they refresh on the next session.
//
// A nil filter, the default, subscribes to every backend exactly as before.
// The filter may be called concurrently and must be safe for concurrent use.
func WithListChangedFilter(allowed func(workloadID string) bool) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		if allowed != nil {
			f.listChangedAllowed = allowed
		}
	}
}

// WithRevisionLookup supplies a function that reports a backend's cached MCP
// revision (Legacy vs. Modern) by workload ID, so initOneBackend can skip
// connecting to a backend known to speak the stateless Modern (2026-07-28)
// revision. The Modern request path does not use this persistent backend
// session, so skipping it avoids unnecessary connection setup — see
// initOneBackend's doc comment for the rationale.
//
// The lookup's second return distinguishes "known Modern" from "unprobed"
// (including RevisionLegacy's zero value): only a confirmed Modern result
// skips the connect. A nil lookup (the default) or a cache miss reproduces
// today's behaviour exactly — every backend gets an unconditional connect
// attempt.
//
// A func value, not an interface, per the option-pattern rule in
// .claude/rules/go-style.md: it stays compile-time safe without exposing
// CachedRevision on vmcp.BackendClient for every implementation to satisfy.
//
// Concurrency: lookup is called from the per-backend init goroutines started
// by makeBaseSession, up to maxConcurrency at once, so it must be safe for
// concurrent use.
func WithRevisionLookup(lookup func(workloadID string) (mcpparser.Revision, bool)) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		f.revisionLookup = lookup
	}
}

// WithDialControlResolver supplies a dial-control hook chosen per backend, so an
// embedder can apply a per-backend dial policy to the connections opened at
// session init (MakeSessionWithID and RestoreSession). Mirrors WithRevisionLookup
// / WithRequestTimeoutResolver: the resolver receives a backend workload ID and
// returns the net.Dialer.Control hook to install for that backend, or nil to
// leave it on http.DefaultTransport.
//
// The returned hook fires after DNS resolution and before the TCP handshake,
// receiving the resolved peer IP — so it can enforce a per-backend dial policy
// (e.g. refuse dials into private ranges to blunt SSRF / DNS-rebinding) on
// backend endpoints that may be operator- or attacker-influenceable. A nil
// resolver (the default), or a resolver that returns nil for a given workload,
// leaves that backend's transport on http.DefaultTransport — byte-for-byte
// unchanged from the no-hook path.
//
// It is the session-factory counterpart to pkg/vmcp/client.WithDialControl,
// which guards the aggregation and tool-call paths; without this option those
// paths could be guarded while session-init dials were not. The returned hook
// matches net.Dialer.Control exactly, but the option shapes differ: this one is
// a per-backend resolver, whereas client.WithDialControl is not (yet) per-backend.
// See backend.WithDialControlResolver for the full security caveats — including
// that the resolver only SELECTS a hook, so the returned hook must itself inspect
// the resolved address or it gives no SSRF/DNS-rebinding protection (per-TCP-dial
// not per-request, proxy transparency, both IP families).
//
// Concurrency: the resolver is called from the per-backend init goroutines
// started by makeBaseSession, up to maxConcurrency at once, so it must be safe
// for concurrent use.
func WithDialControlResolver(
	resolver func(workloadID string) func(network, address string, c syscall.RawConn) error,
) MultiSessionFactoryOption {
	return func(f *defaultMultiSessionFactory) {
		f.dialControlResolver = resolver
	}
}

// NewSessionFactory creates a MultiSessionFactory that connects to backends
// over HTTP using the given outgoing auth registry.
func NewSessionFactory(registry vmcpauth.OutgoingAuthRegistry, opts ...MultiSessionFactoryOption) MultiSessionFactory {
	f := newSessionFactoryWithConnector(nil, opts...)
	f.connector = backend.NewHTTPConnector(
		registry,
		backend.WithRequestTimeoutResolver(f.requestTimeoutResolver),
		backend.WithDialControlResolver(f.dialControlResolver),
	)
	return f
}

// newSessionFactoryWithConnector creates a MultiSessionFactory backed by an
// arbitrary connector. Used by tests to inject a fake connector without
// requiring real HTTP backends.
func newSessionFactoryWithConnector(connector backendConnector, opts ...MultiSessionFactoryOption) *defaultMultiSessionFactory {
	f := &defaultMultiSessionFactory{
		connector:          connector,
		maxConcurrency:     defaultMaxBackendInitConcurrency,
		backendInitTimeout: defaultBackendInitTimeout,
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

// initResult captures the outcome of initialising a single backend.
type initResult struct {
	target *vmcp.BackendTarget
	conn   backend.Session
	caps   *vmcp.CapabilityList
}

// initOutcome classifies how one backend's initialisation ended, so
// makeBaseSession can tell a genuine failure apart from a skip that is not one
// when deciding what to log.
type initOutcome int

const (
	// initConnected: the backend connected and is held by the session.
	initConnected initOutcome = iota
	// initFailed: the backend failed on its own account (connector error,
	// its per-backend timeout, or nil conn/caps); already logged at WARN.
	initFailed
	// initSkippedModern: the backend is known Modern and holds no session by
	// design (see initOneBackend).
	initSkippedModern
	// initCutOff: the session's context ended (WithSessionInitTimeout deadline
	// or caller cancellation) before the backend was started or finished.
	initCutOff
)

// initOneBackend attempts to connect and initialise a single backend.
// It is called from a goroutine inside MakeSession and handles all partial-
// initialisation cases: connector errors, and nil conn/caps without an error.
// Returns a non-nil *initResult (with initConnected) on success, and nil with
// the reason otherwise: initSkippedModern for a deliberate Modern (2026-07-28
// revision) skip, initCutOff when the connector failed because ctx itself has
// ended, and initFailed for everything else.
//
// Why a known Modern backend is skipped. go-sdk can negotiate Modern
// through server/discover, and its stateful-server rejection is no longer the
// `session not found` behavior described by the earlier comment. The go-sdk client
// can open subscriptions/listen when the backend advertises push capabilities;
// that is a long-lived per-request stream, not a session the vMCP factory needs
// to retain. This factory holds backend sessions for the Legacy session path
// (including list_changed forwarding and resume hints), while Modern calls use
// the request-scoped `modernCall` path and carry their protocol metadata on each
// request. A confirmed Modern backend therefore has no useful persistent
// BackendClient session to add to this MultiSession.
//
// Known caveat (#5992): the direction that matters here — a backend redeployed
// stateless→stateful, so a cached Modern label is now wrong — self-corrects only
// on error. The Modern call fails, dispatch's isRevisionMismatch fires and
// reclassify flips the cache (pkg/vmcp/client/client.go). (The opposite
// direction, Legacy→Modern, does self-heal on success: legacyInit flips the
// cache when initialize negotiates Modern, added in #5997.) So calls are never
// wrong for long, but until some call has re-probed, this method keeps skipping
// a backend that now wants a connection, and that session holds none for it —
// list_changed propagation is lost until a NEW session is created after the
// reclassification. Closing that window needs a periodic re-probe, which is
// #5992's remaining scope, not this method's.
//
// Cold start: the revision cache is populated by the first backend call
// through dispatch (probeRevision) or, when configured, the health monitor's
// periodic check — neither is ordered before the first client session. Until
// that cache is warm, each new session may ask the connector to create a
// backend client before vMCP knows it is Modern; those sessions can therefore
// incur unnecessary connection setup. Sessions created after the cache is warm
// skip the Modern backend connection.
func (f *defaultMultiSessionFactory) initOneBackend(
	ctx context.Context,
	b *vmcp.Backend,
	identity *auth.Identity,
	sessionHint string,
	sink backend.ListChangedSink,
) (*initResult, initOutcome) {
	target := vmcp.BackendToTarget(b)

	if f.isKnownModern(target.WorkloadID) {
		slog.Debug("Skipping backend connection for Modern backend; no session to hold",
			"backendID", b.ID,
			"backendName", b.Name,
		)
		return nil, initSkippedModern
	}

	// A longer per-workload request timeout extends the DEFAULT init allowance
	// so a slow backend still gets to finish. An explicit backend-init timeout
	// is a deliberate cap and is never raised: the operator set it precisely
	// because this backend can stall the handshake past the client's patience.
	// Either way bCtx derives from ctx, so a session-init deadline that
	// expires sooner (WithSessionInitTimeout) still wins.
	initTimeout := f.backendInitTimeout
	if !f.backendInitTimeoutSet && f.requestTimeoutResolver != nil {
		if requestTimeout := f.requestTimeoutResolver(target.WorkloadID); requestTimeout > initTimeout {
			initTimeout = requestTimeout
		}
	}
	bCtx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()

	// Dropping the sink here is what keeps a backend that never services the
	// subscribe from stalling this handshake: the connector only opens the
	// standalone notification stream when it has a sink to feed.
	if sink != nil && !f.listChangedEnabled(target.WorkloadID) {
		slog.Debug("Backend excluded from list_changed propagation; not subscribing",
			"backendID", b.ID,
			"backendName", b.Name,
		)
		sink = nil
	}

	conn, caps, err := f.connector(bCtx, target, identity, sessionHint, sink)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		// Narrows the WARN to DEBUG when the backend has resolved to Modern
		// since the pre-connect check — either an era mismatch that lost the
		// cold-start race (the expected case, see this method's doc comment) or
		// an unrelated genuine failure (transport, auth) on a backend that
		// happens to be Modern. Both are cases where a WARN would misinform.
		if f.isKnownModern(target.WorkloadID) {
			slog.Debug("Backend failed to initialise and is now known Modern; skipping",
				"backendID", b.ID,
				"backendName", b.Name,
				"error", err,
			)
			return nil, initSkippedModern
		}
		// The session's context ended, not just this backend's own timeout:
		// the backend did not fail so much as run out of session budget (or
		// the caller left). makeBaseSession logs one line naming every such
		// backend, so a per-backend WARN here would only repeat it.
		if ctx.Err() != nil {
			slog.Debug("Backend initialisation cut off by the session context; skipping",
				"backendID", b.ID,
				"backendName", b.Name,
				"error", err,
			)
			return nil, initCutOff
		}
		slog.Warn("Failed to initialise backend for session; continuing without it",
			"backendID", b.ID,
			"backendName", b.Name,
			"error", err,
		)
		return nil, initFailed
	}
	if conn == nil || caps == nil {
		if conn != nil {
			_ = conn.Close()
		}
		slog.Warn("Backend connector returned nil conn or caps with no error; skipping backend",
			"backendID", b.ID,
			"backendName", b.Name,
		)
		return nil, initFailed
	}
	return &initResult{target: target, conn: conn, caps: caps}, initConnected
}

// cutOffOutcome classifies a backend that never reached the connector because
// the session's context ended first. A known-Modern backend would not have
// held a session anyway, so it is reported as a Modern skip rather than as a
// backend that missed the session budget.
func (f *defaultMultiSessionFactory) cutOffOutcome(b *vmcp.Backend) initOutcome {
	if f.isKnownModern(b.ID) {
		return initSkippedModern
	}
	return initCutOff
}

// sessionInitContext derives the context for the backend fan-out, bounded by
// sessionInitTimeout when one is configured. The returned cancel must always
// be called.
func (f *defaultMultiSessionFactory) sessionInitContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if f.sessionInitTimeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, f.sessionInitTimeout)
}

// logCutOffBackends emits a single line naming the backends that the session's
// context cut off (see initCutOff), or nothing when there were none. ctx is the
// caller's context and initCtx the fan-out context derived from it, which has
// necessarily ended if any backend was cut off.
//
// A deadline is logged at WARN: it fires only when backends are too slow, an
// operator-side condition the operator needs to see, and the cut-off backends
// log nothing at WARN themselves (initOneBackend narrows them to DEBUG), so a
// session emits at most this one line in place of the per-backend failure WARN
// a stalled backend's own timeout produces today. The line names
// sessionInitTimeout only when that deadline is the one that fired; a deadline
// inherited from the caller (such as restore's own cap) is reported as such.
// Caller cancellation is the client walking away, so it stays at DEBUG.
func (f *defaultMultiSessionFactory) logCutOffBackends(
	ctx, initCtx context.Context,
	backends []*vmcp.Backend,
	outcomes []initOutcome,
) {
	var skipped []string
	for i, o := range outcomes {
		if o == initCutOff {
			skipped = append(skipped, backends[i].ID)
		}
	}
	if len(skipped) == 0 {
		return
	}
	if errors.Is(initCtx.Err(), context.DeadlineExceeded) {
		if f.sessionInitTimeout > 0 && ctx.Err() == nil {
			slog.Warn("Session initialisation deadline reached; continuing without backends that did not finish in time",
				"skippedBackendIDs", skipped,
				"backendCount", len(backends),
				"sessionInitTimeout", f.sessionInitTimeout,
			)
			return
		}
		slog.Warn("Caller's deadline reached during session initialisation; continuing without backends that did not finish",
			"skippedBackendIDs", skipped,
			"backendCount", len(backends),
		)
		return
	}
	slog.Debug("Session initialisation cancelled; continuing without backends that did not finish",
		"skippedBackendIDs", skipped,
		"backendCount", len(backends),
		"error", initCtx.Err(),
	)
}

// listChangedEnabled reports whether workloadID should be subscribed to. No
// filter means subscribe, preserving the historical behaviour.
func (f *defaultMultiSessionFactory) listChangedEnabled(workloadID string) bool {
	if f.listChangedAllowed == nil {
		return true
	}
	return f.listChangedAllowed(workloadID)
}

// isKnownModern reports whether workloadID's cached revision is confirmed
// Modern. Returns false for an unprobed backend or when no lookup is
// configured — indistinguishable from "attempt the connect" in either case.
func (f *defaultMultiSessionFactory) isKnownModern(workloadID string) bool {
	if f.revisionLookup == nil {
		return false
	}
	rev, known := f.revisionLookup(workloadID)
	return known && rev == mcpparser.RevisionModern
}

// buildRoutingTable populates a RoutingTable and capability lists from a sorted
// slice of initResults. Results must be pre-sorted by WorkloadID so that the
// alphabetically-earlier backend wins when two backends share a capability name.
func buildRoutingTable(results []initResult) (*vmcp.RoutingTable, []vmcp.Tool, []vmcp.Resource, []vmcp.Prompt) {
	rt := &vmcp.RoutingTable{
		Tools:     make(map[string]*vmcp.BackendTarget),
		Resources: make(map[string]*vmcp.BackendTarget),
		Prompts:   make(map[string]*vmcp.BackendTarget),
	}
	var tools []vmcp.Tool
	var resources []vmcp.Resource
	var prompts []vmcp.Prompt

	for _, r := range results {
		for _, tool := range r.caps.Tools {
			if _, ok := rt.Tools[tool.Name]; !ok {
				tools = append(tools, tool)
				rt.Tools[tool.Name] = r.target
			}
		}
		for _, res := range r.caps.Resources {
			if _, ok := rt.Resources[res.URI]; !ok {
				resources = append(resources, res)
				rt.Resources[res.URI] = r.target
			}
		}
		for _, prompt := range r.caps.Prompts {
			if _, ok := rt.Prompts[prompt.Name]; !ok {
				prompts = append(prompts, prompt)
				rt.Prompts[prompt.Name] = r.target
			}
		}
	}
	return rt, tools, resources, prompts
}

// MakeSessionWithID implements MultiSessionFactory.
func (f *defaultMultiSessionFactory) MakeSessionWithID(
	ctx context.Context,
	id string,
	identity *auth.Identity,
	backends []*vmcp.Backend,
	sink ListChangedSink,
) (MultiSession, error) {
	if err := validateSessionID(id); err != nil {
		return nil, err
	}
	return f.makeSession(ctx, id, identity, backends, sink)
}

// validateSessionID checks that id is non-empty and contains only visible
// ASCII characters (0x21–0x7E) as required by the MCP specification.
func validateSessionID(id string) error {
	if id == "" {
		return fmt.Errorf("session ID must not be empty")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x21 || c > 0x7E {
			return fmt.Errorf("session ID contains invalid character at index %d (0x%02X): must be visible ASCII (0x21–0x7E)", i, c)
		}
	}
	return nil
}

// populateBackendMetadata writes backend metadata to the transport session.
// It writes MetadataKeyBackendIDs (comma-separated, sorted workload IDs) and,
// for each backend that reports a non-empty session ID,
// MetadataKeyBackendSessionPrefix+workloadID. Backends with an empty session ID
// (e.g. SSE transports) are included in MetadataKeyBackendIDs but have no
// per-session-ID key, so downstream restore logic can treat key presence as a
// usable hint. IDs are extracted from the already-sorted results slice to avoid
// a second sort.
func populateBackendMetadata(transportSess transportsession.Session, results []initResult) {
	ids := make([]string, len(results))
	for i, r := range results {
		ids[i] = r.target.WorkloadID
		if sessID := r.conn.SessionID(); sessID != "" {
			transportSess.SetMetadata(MetadataKeyBackendSessionPrefix+r.target.WorkloadID, sessID)
		}
	}
	// Always write MetadataKeyBackendIDs — key presence distinguishes explicit
	// zero-backend from absent/corrupted metadata (see const doc).
	transportSess.SetMetadata(MetadataKeyBackendIDs, strings.Join(ids, ","))
}

// makeBaseSession initialises backends and assembles a defaultMultiSession
// WITHOUT applying the session-binding security wrapper.
// Callers are responsible for wrapping the result with the appropriate decorator
// (BindSession for new sessions, RestoreSessionBinding for restored ones).
func (f *defaultMultiSessionFactory) makeBaseSession(
	ctx context.Context,
	sessID string,
	identity *auth.Identity,
	backends []*vmcp.Backend,
	sessionHints map[string]string,
	sink backend.ListChangedSink,
) *defaultMultiSession {
	filtered := make([]*vmcp.Backend, 0, len(backends))
	for _, b := range backends {
		if b == nil {
			slog.Warn("Skipping nil backend entry during session creation")
			continue
		}
		filtered = append(filtered, b)
	}
	backends = filtered

	// The deadline covers the fan-out only. Established connections outlive it,
	// just as they already outlive initOneBackend's per-backend ctx: the HTTP
	// connector starts each transport with context.Background().
	initCtx, cancel := f.sessionInitContext(ctx)
	defer cancel()

	rawResults := make([]*initResult, len(backends))
	outcomes := make([]initOutcome, len(backends))
	sem := make(chan struct{}, f.maxConcurrency)
	var wg sync.WaitGroup
	wg.Add(len(backends))
	for i, b := range backends {
		go func(i int, b *vmcp.Backend) {
			defer wg.Done()
			// Context-aware acquire: a backend still queued for a slot when
			// the session's context ends is never started.
			select {
			case sem <- struct{}{}:
			case <-initCtx.Done():
				outcomes[i] = f.cutOffOutcome(b)
				return
			}
			defer func() { <-sem }()
			// select picks at random when both cases are ready, so re-check:
			// an already-ended context must never reach the connector.
			if initCtx.Err() != nil {
				outcomes[i] = f.cutOffOutcome(b)
				return
			}
			rawResults[i], outcomes[i] = f.initOneBackend(initCtx, b, identity, sessionHints[b.ID], sink)
		}(i, b)
	}
	wg.Wait()
	f.logCutOffBackends(ctx, initCtx, backends, outcomes)

	connections := make(map[string]backend.Session, len(backends))
	backendSessions := make(map[string]string, len(backends))
	results := make([]initResult, 0, len(backends))
	for _, r := range rawResults {
		if r == nil {
			continue
		}
		connections[r.target.WorkloadID] = r.conn
		backendSessions[r.target.WorkloadID] = r.conn.SessionID()
		results = append(results, *r)
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].target.WorkloadID < results[j].target.WorkloadID
	})

	// Only warn when at least one backend genuinely failed — a set that skipped
	// every backend as Modern is working as designed, not a failure. Backends cut
	// off by the session's context are not failures either, and once any were
	// cut off the "every backend failed" claim would be false; logCutOffBackends
	// has already reported them. The message deliberately does NOT say the session
	// has no capabilities: on the Serve path those come from the core, not from
	// these connections, so a session with zero held connections still lists and
	// calls tools normally. What is actually lost is list_changed propagation.
	if len(results) == 0 && slices.Contains(outcomes, initFailed) && !slices.Contains(outcomes, initCutOff) {
		slog.Warn("No backend held a session for this session; every non-Modern backend failed to initialise",
			"backendCount", len(backends))
	}

	// The core is the single source of capability aggregation/advertising (the factory never
	// aggregates), so the routing table is built from the raw backend capabilities with no
	// overrides/conflict-resolution/filter; advertised and resolved tools are identical.
	routingTable, advertisedTools, allResources, allPrompts := buildRoutingTable(results)
	allResolvedTools := advertisedTools

	transportSess := transportsession.NewStreamableSession(sessID)
	populateBackendMetadata(transportSess, results)

	return &defaultMultiSession{
		Session:         transportSess,
		connections:     connections,
		routingTable:    routingTable,
		tools:           advertisedTools,
		allTools:        allResolvedTools,
		resources:       allResources,
		prompts:         allPrompts,
		backendSessions: backendSessions,
		queue:           newAdmissionQueue(),
	}
}

// makeSession resolves the identity binding once, before initializing any
// backends, then persists it and applies the session-binding security wrapper.
func (f *defaultMultiSessionFactory) makeSession(
	ctx context.Context,
	sessID string,
	identity *auth.Identity,
	backends []*vmcp.Backend,
	sink backend.ListChangedSink,
) (MultiSession, error) {
	bindingID, err := security.ResolveBinding(identity)
	if err != nil {
		return nil, err
	}
	baseSession := f.makeBaseSession(ctx, sessID, identity, backends, nil, sink)

	decorated, err := security.BindSession(baseSession, bindingID)
	if err != nil {
		_ = baseSession.Close()
		return nil, err
	}
	return decorated, nil
}

// RestoreSession implements MultiSessionFactory.
// It reconnects to the backends whose IDs are listed in storedMetadata, rebuilds
// the routing table, and reapplies the session-binding decorator from the stored
// identity binding. Because the original bearer token is not persisted, backend
// connectors receive nil identity; live requests carry a fully-populated identity
// on req.Context() from TokenValidator.Middleware.
func (f *defaultMultiSessionFactory) RestoreSession(
	ctx context.Context,
	id string,
	storedMetadata map[string]string,
	allBackends []*vmcp.Backend,
) (MultiSession, error) {
	if err := validateSessionID(id); err != nil {
		return nil, err
	}

	// MetadataKeyBackendIDs must be present. An absent key means the metadata
	// was never fully initialised (placeholder session) or is corrupted; treat
	// it as a hard error so we don't silently connect to zero backends when a
	// non-empty list was expected.
	storedBackendIDs, backendIDsPresent := storedMetadata[MetadataKeyBackendIDs]
	if !backendIDsPresent {
		return nil, fmt.Errorf("RestoreSession: %q metadata key absent (corrupted or placeholder metadata)",
			MetadataKeyBackendIDs)
	}

	// Filter allBackends to the subset originally connected in this session.
	filteredBackends := filterBackendsByStoredIDs(allBackends, storedBackendIDs)

	// Validate and read the stored identity binding. This key is written by
	// BindSession at session-creation time and identifies whether the session
	// was bound to an authenticated identity or was anonymous.
	storedBinding, hasBinding := storedMetadata[sessiontypes.MetadataKeyIdentityBinding]
	if !hasBinding {
		// Legacy token-hash key present confirms not corrupted — safe to invalidate.
		if _, hasLegacy := storedMetadata[sessiontypes.MetadataKeyTokenHash]; hasLegacy {
			slog.Warn("RestoreSession: legacy session missing identity binding; invalidating",
				"reason", "legacy_session_missing_identity_binding",
			)
			return nil, transportsession.ErrSessionNotFound
		}
		return nil, fmt.Errorf("RestoreSession: %q metadata key absent (corrupted session metadata)",
			sessiontypes.MetadataKeyIdentityBinding)
	}

	// Validate that the stored binding is parsable (or the unauthenticated
	// sentinel) before proceeding. A malformed value indicates corrupted metadata.
	// We do NOT construct a partial *auth.Identity here: the original bearer
	// token is not persisted, so UpstreamTokens cannot be recovered. Fabricating
	// a struct with empty Token and UpstreamTokens would violate the contract that
	// a non-nil *auth.Identity is always fully populated (see pkg/auth/identity.go).
	// Backend connectors receive nil identity; live tool calls already carry a
	// complete identity on req.Context() from TokenValidator.Middleware. See #5336.
	if !binding.IsUnauthenticated(storedBinding) {
		if _, _, ok := binding.Parse(storedBinding); !ok {
			return nil, fmt.Errorf("RestoreSession: stored identity binding is malformed")
		}
	}

	// Extract stored per-backend session IDs as hints so each backend can
	// resume its session (via Mcp-Session-Id) rather than starting a new one.
	sessionHints := make(map[string]string, len(filteredBackends))
	for _, b := range filteredBackends {
		if hint := storedMetadata[MetadataKeyBackendSessionPrefix+b.ID]; hint != "" {
			sessionHints[b.ID] = hint
		}
	}

	// Build the base session (backend connections + routing table) without the
	// security wrapper. Pass nil identity — see comment above. Pass nil sink: a
	// cross-pod restore has no SDK ClientSession to resync (the restoring pod may
	// not be the one serving the client's connection), so tools list_changed
	// propagation on this path is a follow-up (#5748 scope: the CreateSession
	// path only).
	baseSession := f.makeBaseSession(ctx, id, nil, filteredBackends, sessionHints, nil)

	// Restore only the identity-binding key from stored metadata. The other
	// keys (MetadataKeyBackendIDs, MetadataKeyBackendSessionPrefix.*) are
	// freshly computed by makeBaseSession from the actual reconnected backends;
	// overwriting them with stored values would make metadata inconsistent if
	// any backend failed to reconnect during restore.
	baseSession.SetMetadata(sessiontypes.MetadataKeyIdentityBinding, storedBinding)

	restored, err := security.RestoreSessionBinding(baseSession, storedBinding)
	if err != nil {
		_ = baseSession.Close()
		return nil, fmt.Errorf("RestoreSession: failed to restore session binding: %w", err)
	}
	return restored, nil
}

// filterBackendsByStoredIDs returns the subset of allBackends whose ID appears in
// the comma-separated storedIDs string. If storedIDs is empty, nil is returned (no backends).
//
// The empty-string case intentionally returns nil rather than all backends: callers
// that store an explicit empty string mean "zero backends connected", and callers that
// omit the key entirely (corrupted/absent metadata) must be handled by the caller before
// invoking this function — relying on empty-string to mean "all backends" is a footgun.
func filterBackendsByStoredIDs(allBackends []*vmcp.Backend, storedIDs string) []*vmcp.Backend {
	ids := ParseBackendIDs(storedIDs)
	if len(ids) == 0 {
		return nil
	}
	idSet := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		idSet[id] = struct{}{}
	}
	filtered := make([]*vmcp.Backend, 0, len(idSet))
	for _, b := range allBackends {
		if b == nil {
			continue
		}
		if _, ok := idSet[b.ID]; ok {
			filtered = append(filtered, b)
		}
	}
	return filtered
}
