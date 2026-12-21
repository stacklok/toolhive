// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

func TestNewRefreshFailureAudit_RejectsInvalidBounds(t *testing.T) {
	t.Parallel()

	_, err := newRefreshFailureAudit(0, time.Minute, nil)
	require.Error(t, err)
	_, err = newRefreshFailureAudit(1, 0, nil)
	require.Error(t, err)
}

func TestRefreshFailureAudit_Admit(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	m, err := newRefreshFailureAudit(10, time.Minute, clock.Now)
	require.NoError(t, err)

	write, suppressed := m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
	assert.True(t, write, "the first failure of a row and reason is written")
	assert.Zero(t, suppressed)

	for range 3 {
		write, _ = m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
		assert.False(t, write, "a repeat inside the window is suppressed")
	}

	clock.Advance(time.Minute - time.Nanosecond)
	write, _ = m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
	assert.False(t, write, "the window is still open just before it ends")

	clock.Advance(time.Nanosecond)
	write, suppressed = m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
	assert.True(t, write, "the first failure after the window is written")
	assert.Equal(t, 4, suppressed, "it carries the failures suppressed since the last one written")

	write, _ = m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
	assert.False(t, write, "writing it opens a new window")
}

// TestRefreshFailureAudit_Eviction pins that the memory is bounded: past its
// size the least recently used row-and-reason pair is forgotten, so its next
// failure is written at once and its suppressed count is dropped, while a
// recently used pair stays suppressed.
func TestRefreshFailureAudit_Eviction(t *testing.T) {
	t.Parallel()

	clock := newFakeClock()
	m, err := newRefreshFailureAudit(2, time.Minute, clock.Now)
	require.NoError(t, err)

	admitRow := func(session string) (bool, int) {
		return m.admit(session, "user-1", "github", reasonUpstreamUnavailable)
	}
	write, _ := admitRow("session-a")
	require.True(t, write)
	write, _ = admitRow("session-b")
	require.True(t, write)
	write, _ = admitRow("session-a")
	require.False(t, write, "a repeat of A is suppressed, and makes A the most recently used pair")
	write, _ = admitRow("session-c")
	require.True(t, write, "C is new; admitting it evicts B, the least recently used pair")

	write, suppressed := admitRow("session-b")
	assert.True(t, write, "the evicted pair's next failure is written at once, inside its window")
	assert.Zero(t, suppressed, "eviction drops the pair's count")

	// Admitting B again evicted A, so A is now forgotten too, and its
	// suppressed repeat is lost with it.
	write, suppressed = admitRow("session-a")
	assert.True(t, write)
	assert.Zero(t, suppressed)
	write, _ = admitRow("session-a")
	assert.False(t, write, "the most recently used pair stays suppressed")
}

func TestRefreshFailureAudit_UnbuiltAdmitsEverything(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    *refreshFailureAudit
	}{
		{name: "nil", m: nil},
		{name: "zero value", m: &refreshFailureAudit{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for range 3 {
				write, suppressed := tt.m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
				assert.True(t, write)
				assert.Zero(t, suppressed)
			}
		})
	}
}

// TestUpstreamAudit_Refreshed_FailureBoundIsPerRowAndReason pins that
// refreshed keys the bound on the row (its session, user and provider) and
// the reason: a failure that differs from a suppressed one in any of them is
// written, while a repeat of the first is not.
func TestUpstreamAudit_Refreshed_FailureBoundIsPerRowAndReason(t *testing.T) {
	t.Parallel()

	auditor, log := newBufferedAuditAuditor(t)
	failures, err := newRefreshFailureAudit(10, time.Minute, newFakeClock().Now)
	require.NoError(t, err)
	a := upstreamAudit{auditor: auditor, issuer: testIssuer, failures: failures}
	row := func(userID, providerID string) *storage.UpstreamTokens {
		return &storage.UpstreamTokens{ProviderID: providerID, UserID: userID, ClientID: testClientID}
	}
	unavailable := fmt.Errorf("upstream %q: %w", "github", upstream.ErrUpstreamUnavailable)
	ctx := coreaudit.ContextWithRequestID(context.Background(), "refresh-request")

	a.refreshed(ctx, "session-1", row("user-1", "github"), unavailable)
	a.refreshed(ctx, "session-1", row("user-1", "github"), unavailable)
	require.Len(t, log.events(t), 1, "a repeat of the same row and reason is suppressed")

	variants := []struct {
		name      string
		sessionID string
		row       *storage.UpstreamTokens
		err       error
	}{
		{name: "another reason", sessionID: "session-1", row: row("user-1", "github"), err: upstream.ErrSubjectMismatch},
		{name: "another session", sessionID: "session-2", row: row("user-1", "github"), err: unavailable},
		{name: "another provider", sessionID: "session-1", row: row("user-1", "google"), err: unavailable},
		{name: "a user-keyed row of another user", sessionID: "", row: row("user-2", "github"), err: unavailable},
	}
	for i, v := range variants {
		a.refreshed(ctx, v.sessionID, v.row, v.err)
		assert.Len(t, log.events(t), i+2, "%s has its own window", v.name)
	}
	audittest.NewChecker().AssertConforms(t, []byte(log.String()))
}

// TestRefresher_Audit_RepeatedFailuresAreBounded pins that a failure that
// repeats on every refresh, such as an IdP outage, writes one event per row,
// reason and window, while the refresher still asks the IdP every time and a
// success is always written.
func TestRefresher_Audit_RepeatedFailuresAreBounded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		refreshErr error
		wantReason string
	}{
		{
			name: "IdP unreachable",
			refreshErr: fmt.Errorf("request failed: %w", &url.Error{
				Op: "Post", URL: "https://idp.example.com/token", Err: errors.New("dial tcp: connection refused"),
			}),
			wantReason: reasonUpstreamUnavailable,
		},
		{
			name:       "refreshed ID token names a different user",
			refreshErr: upstream.ErrSubjectMismatch,
			wantReason: reasonSubjectMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newAuditedRefresherFixture(t)
			clock := newFakeClock()
			failures, err := newRefreshFailureAudit(10, time.Minute, clock.Now)
			require.NoError(t, err)
			f.refresher.audit.failures = failures

			ctx := coreaudit.ContextWithRequestID(context.Background(), "refresh-request")
			const attempts = 5
			f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).
				Return(nil, tt.refreshErr).Times(attempts + 1)
			for range attempts {
				_, err := f.refresher.RefreshAndStore(ctx, refreshAuditSession, f.row)
				require.Error(t, err)
			}
			events := f.log.events(t)
			require.Len(t, events, 1, "repeats inside the window write nothing")
			extra := events[0]["metadata"].(map[string]any)["extra"].(map[string]any)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			assert.NotContains(t, extra, audit.MetadataExtraKeySuppressedRepeats,
				"the first event of a row and reason suppressed nothing")

			clock.Advance(time.Minute)
			_, err = f.refresher.RefreshAndStore(ctx, refreshAuditSession, f.row)
			require.Error(t, err)
			events = f.log.events(t)
			require.Len(t, events, 2, "the first failure after the window is written")
			extra = events[1]["metadata"].(map[string]any)["extra"].(map[string]any)
			assert.Equal(t, audit.OutcomeFailure, events[1]["outcome"])
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			assert.EqualValues(t, attempts-1, extra[audit.MetadataExtraKeySuppressedRepeats],
				"it counts the failures suppressed since the last one written")
			audittest.NewChecker().AssertConforms(t, []byte(f.log.String()))

			// A success is never suppressed, even inside a failure window.
			f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).
				Return(&upstream.Tokens{
					AccessToken: "new-access-token-value", RefreshToken: "new-refresh-token-value",
					ExpiresAt: time.Now().Add(time.Hour),
				}, nil)
			_, err = f.refresher.RefreshAndStore(ctx, refreshAuditSession, f.row)
			require.NoError(t, err)
			events = f.log.events(t)
			require.Len(t, events, 3)
			assert.Equal(t, audit.OutcomeSuccess, events[2]["outcome"])
		})
	}
}
