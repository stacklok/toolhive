// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestPerIPLimiter_ScopedPerIP(t *testing.T) {
	t.Parallel()

	l := newPerIPLimiter(rate.Limit(1), 2)

	// IP A burns its burst of 2.
	assert.True(t, l.allow("10.0.0.1"))
	assert.True(t, l.allow("10.0.0.1"))
	assert.False(t, l.allow("10.0.0.1"), "third request from the same IP within the burst window must be throttled")

	// IP B is unaffected by IP A's exhausted bucket -- this is the whole
	// point of per-IP scoping over a single shared bucket.
	assert.True(t, l.allow("10.0.0.2"))
	assert.True(t, l.allow("10.0.0.2"))
}

func TestClientIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		remoteAddr string
		xff        string
		want       string
	}{
		{name: "host and port", remoteAddr: "203.0.113.5:54321", want: "203.0.113.5"},
		{name: "IPv6 with port", remoteAddr: "[2001:db8::1]:54321", want: "2001:db8::1"},
		{
			name: "X-Forwarded-For is ignored", remoteAddr: "203.0.113.5:54321",
			xff: "1.2.3.4", want: "203.0.113.5",
		},
		{name: "no port falls back to RemoteAddr verbatim", remoteAddr: "not-a-valid-addr", want: "not-a-valid-addr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/oauth/device", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			assert.Equal(t, tt.want, clientIP(req))
		})
	}
}

func TestPerIPLimiter_BoundedEntries(t *testing.T) {
	t.Parallel()

	l := newPerIPLimiter(rate.Limit(0), 1)
	ip := func(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff) }

	// Every IP spends its single token.
	for i := range perIPLimiterMaxEntries + 100 {
		require.True(t, l.allow(ip(i)))
	}

	l.mu.Lock()
	assert.Equal(t, perIPLimiterMaxEntries, l.limiters.Len(), "the map must not grow past its bound")
	l.mu.Unlock()

	// The most recent IPs keep their empty buckets.
	assert.False(t, l.allow(ip(perIPLimiterMaxEntries+99)))
	// The oldest IP was dropped, so it starts with a fresh bucket.
	assert.True(t, l.allow(ip(0)))
}
