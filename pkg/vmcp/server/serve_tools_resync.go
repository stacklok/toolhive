// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"log/slog"

	"github.com/stacklok/toolhive/pkg/auth"
)

// ResyncTools asks every registered session whose captured identity satisfies match to
// re-derive its advertised tools, and returns how many sessions it triggered. A nil
// match selects every session. Each triggered session's tool store is replaced and the
// SDK then sends the client notifications/tools/list_changed.
//
// An embedder that wraps the core with a per-identity view calls this when that view
// changes for an identity while the backends themselves have not: neither a backend
// list_changed notification nor a backend health change fires then, so a connected
// client would otherwise keep the tool list it was given at registration. match is
// called synchronously on the caller's goroutine, outside the registry lock, with the
// identity the session was registered for, or nil for an anonymous session. It must
// not block or modify the identity, which is shared with the session's resync runs. A
// panic in match propagates to the caller before any session is triggered or the cache
// is purged.
//
// The re-derivation runs under that registration-time identity, so a view that depends
// on claims that changed after registration (groups, roles) is not seen by it.
//
// The call purges the shared capability cache once, before triggering, like a health
// change does: the cached aggregation for an identity can predate the change. The purge
// is global (every identity), and nothing is purged when match selects no session.
// Per-session coalescing bounds the work, so a burst of calls costs each session at
// most one in-flight re-derivation plus one queued follow-up, and a session already
// mid-run has its follow-up purge again so it cannot serve an entry the in-flight run
// cached from before the change. There is no rate limit: a caller that triggers in a
// loop evicts the shared cache and notifies clients each time, so it must bound its own
// rate. The resync runs on the session's own worker, off the caller's goroutine.
//
// The return value is an upper bound, not a count of clients notified: it includes
// triggers coalesced into a pending run and sessions that ended but are not yet pruned,
// which the worker skips, and a re-derivation that fails is only logged.
//
// Only sessions registered for health-driven fan-out are reachable: passthrough mode
// with backend health monitoring enabled. With monitoring disabled no session is
// registered, so the call always returns 0; that is logged at debug level. In optimizer
// mode the call also does nothing and returns 0, because the advertised meta-tools
// (find_tool, call_tool) do not change; the optimizer's per-session index is likewise
// not rebuilt, a known limitation shared with the health fan-out (#5786).
//
// It reaches only this replica; an embedder running several replicas must call it on
// each of them, because vMCP does not fan it out.
func (s *Server) ResyncTools(match func(*auth.Identity) bool) int {
	if s.optimizerFactory != nil {
		slog.Debug("skipping tools resync (optimizer mode)")
		return 0
	}
	registered := s.healthResync.snapshot()
	if len(registered) == 0 {
		slog.Debug("skipping tools resync: no registered sessions " +
			"(none on this replica, or backend health monitoring is disabled)")
		return 0
	}
	var selected []*listChangedResyncWorker
	for _, w := range registered {
		if match == nil || match(w.identity) {
			selected = append(selected, w)
		}
	}
	if len(selected) == 0 {
		return 0
	}
	s.core.InvalidateCapabilityCache()
	for _, w := range selected {
		w.triggerAfterPurge()
	}
	return len(selected)
}

// ResyncToolsForIdentity is ResyncTools for the sessions of one principal. A session
// matches when the "iss" and "sub" claims of its registration-time identity equal
// issuer and subject, whatever its admission route. That is deliberately wider than the
// session ownership binding, which for a delegated session also includes the route,
// client_id and actor: every delegated session for the same principal matches, for any
// client or actor, so each sees the same change. A session registered without an
// identity never matches, and an empty issuer or subject selects nothing, so a
// malformed key cannot widen into every session. Use ResyncTools(nil) for a change that
// affects all identities.
//
// Like ResyncTools, it reaches only sessions on this replica, and only in passthrough
// mode with backend health monitoring enabled. An embedder running several replicas
// must call it on each of them; vMCP does not fan the call out. The count it returns
// is an upper bound on the sessions resynced (see ResyncTools) and reveals whether this
// replica holds sessions for the principal, so do not expose it to untrusted callers.
//
// A resync does not compare the new tool set with the old one. The session's tool
// store is replaced and the SDK is told about every tool, so a client can receive
// notifications/tools/list_changed even when its set did not change. Call it only
// when the identity's view may have changed.
func (s *Server) ResyncToolsForIdentity(issuer, subject string) int {
	if issuer == "" || subject == "" {
		return 0
	}
	return s.ResyncTools(func(id *auth.Identity) bool {
		if id == nil {
			return false
		}
		iss, _ := id.Claims["iss"].(string)
		sub, _ := id.Claims["sub"].(string)
		return iss == issuer && sub == subject
	})
}
