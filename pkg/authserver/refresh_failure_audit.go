// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	// refreshFailureAuditWindow is how long, after a failed upstream refresh
	// event is written, a failure of the same row for the same reason is
	// counted instead of written.
	refreshFailureAuditWindow = time.Minute

	// refreshFailureAuditMaxEntries bounds the memory of written failure
	// events, in row-and-reason pairs. An evicted pair only lets the next
	// failure of its row for that reason be written early, and drops the
	// count of the failures it suppressed.
	refreshFailureAuditMaxEntries = 10_000
)

// refreshFailureWindow is the state of one row and reason: when its last
// event was written, and how many failures were suppressed since.
type refreshFailureWindow struct {
	writtenAt  time.Time
	suppressed int
}

// refreshFailureAudit bounds the auth_server.upstream_token.refresh failure
// events of one process. These events name a known user and have outcome
// failure: they are neither refusals nor anonymous, so the auth server
// auditor writes each one straight to the log, outside toolhive-core's
// refusal limiter. A failure that repeats on every request (an IdP outage, or
// an ID token that keeps naming another subject) would then write one event
// per request. Only the events are bounded; when the refresher calls the IdP
// does not change (it still skips a refresh token the IdP already rejected,
// see rejectedRefreshes, and that writes no event). A failure of a row for a
// reason is written at most once per window, and the failures suppressed in
// between are counted on the next event written for that row and reason.
//
// It is safe for concurrent use. The nil and zero values admit every event;
// build a bounding one with newRefreshFailureAudit.
type refreshFailureAudit struct {
	mu     sync.Mutex
	cache  *lru.Cache[[sha256.Size]byte, *refreshFailureWindow]
	window time.Duration
	now    func() time.Time
}

func newRefreshFailureAudit(size int, window time.Duration, now func() time.Time) (*refreshFailureAudit, error) {
	if size < 1 {
		return nil, fmt.Errorf("refresh failure audit size must be >= 1, got %d", size)
	}
	if window <= 0 {
		return nil, fmt.Errorf("refresh failure audit window must be > 0, got %s", window)
	}
	if now == nil {
		now = time.Now
	}
	cache, err := lru.New[[sha256.Size]byte, *refreshFailureWindow](size)
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh failure audit cache: %w", err)
	}
	return &refreshFailureAudit{cache: cache, window: window, now: now}, nil
}

// admit reports whether the failure of the row that sessionID, userID and
// providerID name, for reason, is written, and, when it is, how many failures
// of that row and reason were suppressed since the last one written.
func (m *refreshFailureAudit) admit(sessionID, userID, providerID, reason string) (bool, int) {
	if m == nil || m.cache == nil {
		return true, 0
	}
	key := refreshFailureKey(sessionID, userID, providerID, reason)
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.cache.Get(key)
	if ok && now.Sub(w.writtenAt) < m.window {
		w.suppressed++
		return false, 0
	}
	suppressed := 0
	if ok {
		suppressed = w.suppressed
	}
	m.cache.Add(key, &refreshFailureWindow{writtenAt: now})
	return true, suppressed
}

// refreshFailureKey digests the parts, each prefixed with its length so that
// no two lists share an encoding. The session id is credential-adjacent, so
// only its digest is kept.
func refreshFailureKey(parts ...string) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(p))
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}
