// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"sync"
	"time"

	"golang.org/x/exp/jsonrpc2"
)

// cancelIndex lets forwardCancellation find, from a session and the id its
// client chose for a request, the composite key the proxy sent that request
// upstream under (see createWaiter), so a notifications/cancelled can be
// rewritten to an id the backend knows.
//
// It is deliberately separate from the waiter (waiters/idRestore). The waiter
// lives as long as the client's POST: some clients (the go-sdk one) close the
// POST before they send the cancellation, and the backend is still working on
// the request then. An entry instead follows the backend side of the request:
// it is added before the request is sent upstream, and removed when the backend
// answers it (routeResponseToWaiter), when a cancellation for it is forwarded
// (take), or after ttl, so a request the backend never answers does not keep
// its entry forever. Expired entries are swept lazily from add. A
// subscription stream has no request timeout, so its entry has no ttl either
// and is removed when the stream's handler returns (addStream).
//
// Entries are also recorded for sessionless requests (whose routing token no
// cancellation can name, since handlePostMessage only accepts notifications on
// a real session); they are released the same way.
type cancelIndex struct {
	ttl time.Duration

	mu        sync.Mutex
	byRequest map[cancelRequestKey]map[string]struct{}
	byKey     map[string]*cancelEntry
	nextSweep time.Time
}

// cancelRequestKey names a request as its client does: its session and its
// JSON-RPC id. Admission keeps ids exact (mcp.DecodeMessage), so an id only
// ever holds a string or an int64 and is comparable.
type cancelRequestKey struct {
	sessID string
	id     jsonrpc2.ID
}

// cancelEntry is one request in flight upstream under composite key ck.
type cancelEntry struct {
	ck      string
	owner   cancelRequestKey
	expires time.Time
	// cancelled is closed by whoever takes the entry, once its cancellation
	// has been forwarded, to end the client's request locally.
	cancelled chan struct{}
}

func newCancelIndex(ttl time.Duration) *cancelIndex {
	return &cancelIndex{
		ttl:       ttl,
		byRequest: map[cancelRequestKey]map[string]struct{}{},
		byKey:     map[string]*cancelEntry{},
	}
}

// add records that session sessID's request id was sent upstream as ck. The
// returned channel is closed if a cancellation for the request is forwarded
// (see take).
func (c *cancelIndex) add(sessID string, id jsonrpc2.ID, ck string, now time.Time) <-chan struct{} {
	return c.addEntry(sessID, id, ck, now, now.Add(c.ttl))
}

// addStream is add for a subscription stream, which has no request timeout:
// its entry does not expire, and the caller removes it when the stream ends.
func (c *cancelIndex) addStream(sessID string, id jsonrpc2.ID, ck string, now time.Time) <-chan struct{} {
	return c.addEntry(sessID, id, ck, now, time.Time{})
}

// addEntry records the entry; a zero expires means it never expires.
func (c *cancelIndex) addEntry(sessID string, id jsonrpc2.ID, ck string, now, expires time.Time) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !now.Before(c.nextSweep) {
		c.sweepLocked(now)
		c.nextSweep = now.Add(c.ttl)
	}
	owner := cancelRequestKey{sessID: sessID, id: id}
	e := &cancelEntry{ck: ck, owner: owner, expires: expires, cancelled: make(chan struct{})}
	c.byKey[ck] = e
	if c.byRequest[owner] == nil {
		c.byRequest[owner] = map[string]struct{}{}
	}
	c.byRequest[owner][ck] = struct{}{}
	return e.cancelled
}

// remove forgets ck: the backend answered it, or it was never sent.
func (c *cancelIndex) remove(ck string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[ck]; ok {
		c.deleteLocked(e)
	}
}

// take removes and returns the unexpired entries for session sessID's request
// id; usually one, but a client that reuses an id while the first request is
// in flight has several. The caller owns the returned entries and must close
// each one's cancelled channel.
func (c *cancelIndex) take(sessID string, id jsonrpc2.ID, now time.Time) []*cancelEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	var taken []*cancelEntry
	for ck := range c.byRequest[cancelRequestKey{sessID: sessID, id: id}] {
		e := c.byKey[ck]
		c.deleteLocked(e)
		if !e.expiredAt(now) {
			taken = append(taken, e)
		}
	}
	return taken
}

// size returns the number of entries, expired or not.
func (c *cancelIndex) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.byKey)
}

// sweepLocked drops every entry that has expired at now. c.mu must be held.
func (c *cancelIndex) sweepLocked(now time.Time) {
	for _, e := range c.byKey {
		if e.expiredAt(now) {
			c.deleteLocked(e)
		}
	}
}

// expiredAt reports whether e has expired at now.
func (e *cancelEntry) expiredAt(now time.Time) bool {
	return !e.expires.IsZero() && !now.Before(e.expires)
}

// deleteLocked removes e from both maps. c.mu must be held.
func (c *cancelIndex) deleteLocked(e *cancelEntry) {
	delete(c.byKey, e.ck)
	keys := c.byRequest[e.owner]
	delete(keys, e.ck)
	if len(keys) == 0 {
		delete(c.byRequest, e.owner)
	}
}
