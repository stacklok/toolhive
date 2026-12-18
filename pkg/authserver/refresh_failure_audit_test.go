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

	write, _ = m.admit("session-1", "user-1", "github", reasonSubjectMismatch)
	assert.True(t, write, "another reason of the same row has its own window")
	write, _ = m.admit("session-2", "user-1", "github", reasonUpstreamUnavailable)
	assert.True(t, write, "another session has its own window")
	write, _ = m.admit("", "user-2", "github", reasonUpstreamUnavailable)
	assert.True(t, write, "a user-keyed row of another user has its own window")
	write, _ = m.admit("session-1", "user-1", "google", reasonUpstreamUnavailable)
	assert.True(t, write, "another provider's row has its own window")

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

func TestRefreshFailureAudit_NilAdmitsEverything(t *testing.T) {
	t.Parallel()

	var m *refreshFailureAudit
	for range 3 {
		write, suppressed := m.admit("session-1", "user-1", "github", reasonUpstreamUnavailable)
		assert.True(t, write)
		assert.Zero(t, suppressed)
	}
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
