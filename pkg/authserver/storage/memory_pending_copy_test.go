// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sharesBytes reports whether two non-empty strings start at the same byte.
func sharesBytes(a, b string) bool {
	return unsafe.StringData(a) == unsafe.StringData(b)
}

func TestMemoryStorage_StorePendingAuthorizationCopiesRequestStrings(t *testing.T) {
	t.Parallel()

	// Every request-derived value is a substring of one large string, as
	// values parsed from an HTTP request line are.
	line := "GET http://" + strings.Repeat("h", 64<<10) +
		"/oauth/authorize?state=st&code_challenge=cc&code_challenge_method=S256" +
		"&redirect_uri=https://c/cb&scope=openid&resource=https://r&provider=p1 HTTP/1.1"
	value := func(key string) string {
		start := strings.Index(line, key+"=") + len(key) + 1
		end := start + strings.IndexAny(line[start:], "& ")
		return line[start:end]
	}
	pending := &PendingAuthorization{
		ClientID:      "client",
		RedirectURI:   value("redirect_uri"),
		State:         value("state"),
		PKCEChallenge: value("code_challenge"),
		PKCEMethod:    value("code_challenge_method"),
		Scopes:        []string{value("scope")},
		Resource:      value("resource"),
		Connect:       &ConnectTarget{Provider: value("provider")},
		SessionID:     "session",
		CreatedAt:     time.Now(),
	}

	t.Run("stored values are copies", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingAuthorization(ctx, "internal", pending))

			s.mu.RLock()
			stored := s.pendingAuthorizations["internal"].value
			s.mu.RUnlock()

			pairs := map[string][2]string{
				"redirect_uri":          {stored.RedirectURI, pending.RedirectURI},
				"state":                 {stored.State, pending.State},
				"code_challenge":        {stored.PKCEChallenge, pending.PKCEChallenge},
				"code_challenge_method": {stored.PKCEMethod, pending.PKCEMethod},
				"scope":                 {stored.Scopes[0], pending.Scopes[0]},
				"resource":              {stored.Resource, pending.Resource},
				"provider":              {stored.Connect.Provider, pending.Connect.Provider},
			}
			for name, pair := range pairs {
				assert.Equal(t, pair[1], pair[0], name)
				assert.False(t, sharesBytes(pair[0], pair[1]), "%s must not share the request's bytes", name)
			}
		})
	})
}
