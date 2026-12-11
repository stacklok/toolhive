// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net"
	"net/http"
	"sync"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/time/rate"
)

// perIPLimiterMaxEntries is how many distinct IPs perIPLimiter tracks. When it
// is full, the least recently used IP's bucket is dropped. A bucket that has
// gone unused for burst/rate seconds is full again, so dropping it changes
// nothing for that IP; only an IP that is actively spending tokens while
// 8192 other IPs arrive can get a fresh bucket early, and each of those other
// IPs has a bucket of its own anyway.
const perIPLimiterMaxEntries = 8192

// perIPLimiter buckets golang.org/x/time/rate.Limiters by client IP, unlike
// registerLimiter/deviceAuthorizationLimiter's per-process bucket (see
// registerLimiter's doc comment in handler.go for why those endpoints are
// deliberately NOT per-IP). Device flow's verification page is different:
// it's a human-facing login page a legitimate user retries against (mistyped
// codes), so a single process-wide bucket lets one caller -- malicious or just
// persistent -- burn the shared burst and starve every other concurrent login
// on the server. Per-IP scoping bounds that blast radius to one caller's own
// IP.
//
// The buckets live in a fixed-size LRU, so memory and the cost of each call
// stay constant however many addresses send requests.
type perIPLimiter struct {
	mu       sync.Mutex
	limiters *simplelru.LRU[string, *rate.Limiter]
	limit    rate.Limit
	burst    int
}

// newPerIPLimiter returns a perIPLimiter granting each distinct IP its own
// token bucket at the given rate/burst.
func newPerIPLimiter(limit rate.Limit, burst int) *perIPLimiter {
	limiters, err := simplelru.NewLRU[string, *rate.Limiter](perIPLimiterMaxEntries, nil)
	if err != nil {
		// NewLRU fails only for a non-positive size, and the size is a
		// positive constant.
		panic(err)
	}
	return &perIPLimiter{limiters: limiters, limit: limit, burst: burst}
}

// allow reports whether a request from ip may proceed, consuming one token
// from that IP's bucket if so.
func (l *perIPLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	limiter, ok := l.limiters.Get(ip)
	if !ok {
		limiter = rate.NewLimiter(l.limit, l.burst)
		l.limiters.Add(ip, limiter)
	}
	return limiter.Allow()
}

// clientIP extracts the request's client IP from RemoteAddr, deliberately
// ignoring X-Forwarded-For and similar headers: those are attacker-controlled
// input without a trusted, correctly-configured reverse proxy in front of
// this server (see registerLimiter's doc comment in handler.go for the same
// reasoning), and trusting them here would let a client forge a distinct IP
// per request and defeat the very throttling this limiter exists to provide.
func clientIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}
