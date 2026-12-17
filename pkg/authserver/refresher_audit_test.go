// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	xoauth2 "golang.org/x/oauth2"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	storagemocks "github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	upstreammocks "github.com/stacklok/toolhive/pkg/authserver/upstream/mocks"
)

// syncAuditBuffer is a concurrency-safe audit log.
type syncAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// events decodes every audit line written so far.
func (b *syncAuditBuffer) events(t *testing.T) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if line == "" {
			continue
		}
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "audit line is not JSON: %s", line)
		events = append(events, event)
	}
	return events
}

// newBufferedAuditAuditor returns an auth server auditor writing to the
// returned buffer, closed when the test ends.
func newBufferedAuditAuditor(t *testing.T) (*audit.AuthServerAuditor, *syncAuditBuffer) {
	t.Helper()
	buf := &syncAuditBuffer{}
	logger := slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(buf))(slog.DiscardHandler))
	auditor, err := audit.NewAuthServerAuditor(&audit.Config{}, audit.WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
	return auditor, buf
}

// auditedRefresherFixture is a refresher over memory storage holding one
// expired row, with a mock provider and an auditor.
type auditedRefresherFixture struct {
	refresher *upstreamTokenRefresher
	provider  *upstreammocks.MockOAuth2Provider
	log       *syncAuditBuffer
	row       *storage.UpstreamTokens
}

const (
	refreshAuditSession = "refresh-audit-session"
	refreshAuditUser    = "refresh-audit-user"
)

func newAuditedRefresherFixture(t *testing.T) *auditedRefresherFixture {
	t.Helper()
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	row := &storage.UpstreamTokens{
		ProviderID:       "github",
		AccessToken:      "old-access-token-value",
		RefreshToken:     "old-refresh-token-value",
		ExpiresAt:        time.Now().Add(-time.Minute),
		SessionExpiresAt: time.Now().Add(time.Hour),
		UserID:           refreshAuditUser,
		UpstreamSubject:  "upstream-subject",
		ClientID:         testClientID,
	}
	require.NoError(t, stor.StoreUpstreamTokens(context.Background(), refreshAuditSession, "github", row))
	provider := upstreammocks.NewMockOAuth2Provider(gomock.NewController(t))
	auditor, log := newBufferedAuditAuditor(t)
	return &auditedRefresherFixture{
		refresher: &upstreamTokenRefresher{
			providers:            map[string]upstream.OAuth2Provider{"github": provider},
			storage:              stor,
			refreshTokenLifespan: time.Hour,
			audit:                upstreamAudit{auditor: auditor, issuer: testIssuer},
		},
		provider: provider,
		log:      log,
		row:      row,
	}
}

func TestRefresher_Audit_Outcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		refreshErr  error
		wantOutcome string
		wantReason  any
	}{
		{name: "success", wantOutcome: audit.OutcomeSuccess},
		{
			name:        "rejected by the IdP",
			refreshErr:  fmt.Errorf("refresh: %w", upstream.ErrGrantRejected),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "invalid_grant",
		},
		{
			name:        "IdP unreachable",
			refreshErr:  fmt.Errorf("request failed: %w", &url.Error{Op: "Post", URL: "https://idp.example.com/token", Err: errors.New("dial tcp: connection refused")}),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_unavailable",
		},
		{
			name:        "IdP answers with a 5xx",
			refreshErr:  retrieveError(http.StatusBadGateway, ""),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_unavailable",
		},
		{
			name:        "upstream still waiting for discovery",
			refreshErr:  fmt.Errorf("upstream %q: %w", "idp", upstream.ErrUpstreamUnavailable),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_unavailable",
		},
		{
			// A rotated client secret is a misconfiguration, not an outage.
			name:        "IdP refuses the client",
			refreshErr:  retrieveError(http.StatusUnauthorized, "invalid_client"),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "invalid_client",
		},
		{
			name:        "IdP answers a 4xx without an OAuth error code",
			refreshErr:  retrieveError(http.StatusBadRequest, ""),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_error",
		},
		{
			name:        "IdP error code a reason cannot carry",
			refreshErr:  retrieveError(http.StatusBadRequest, "Not A Reason"),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_error",
		},
		{
			name:        "refreshed ID token names a different user",
			refreshErr:  upstream.ErrSubjectMismatch,
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "subject_mismatch",
		},
		{
			name:        "refreshed ID token fails validation",
			refreshErr:  fmt.Errorf("%w: %w", upstream.ErrIDTokenInvalid, errors.New("token is expired")),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "id_token_invalid",
		},
		{
			name:        "refreshed ID token yields no subject",
			refreshErr:  fmt.Errorf("%w: %w", upstream.ErrIdentityResolutionFailed, errors.New("claim missing")),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "identity_resolution_failed",
		},
		{
			name:        "any other failure",
			refreshErr:  errors.New("unexpected token_type"),
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newAuditedRefresherFixture(t)
			f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).
				Return(&upstream.Tokens{
					AccessToken: "new-access-token-value", RefreshToken: "new-refresh-token-value",
					ExpiresAt: time.Now().Add(time.Hour),
				}, tt.refreshErr)

			ctx := coreaudit.ContextWithRequestID(context.Background(), "refresh-request")
			_, err := f.refresher.RefreshAndStore(ctx, refreshAuditSession, f.row)
			assert.Equal(t, tt.refreshErr != nil, err != nil, "refresh error: %v", err)

			events := f.log.events(t)
			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerUpstreamTokenRefresh, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			extra, ok := event["metadata"].(map[string]any)["extra"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				coreaudit.SubjectKeyUserID:        refreshAuditUser,
				coreaudit.SubjectKeyIssuer:        testIssuer,
				coreaudit.SubjectKeyClientID:      testClientID,
			}, event["subjects"])
			assert.Equal(t, map[string]any{"type": "upstream_session", "id": refreshAuditSession, "upstream_provider": "github"},
				event["target"])
			audittest.NewChecker(audittest.WithSecrets(
				"old-access-token-value", "old-refresh-token-value", "new-access-token-value", "new-refresh-token-value",
			)).AssertConforms(t, []byte(f.log.String()))
		})
	}
}

// TestRefresher_Audit_Dedup proves that callers who share one upstream
// refresh produce one event: the singleflight leader's.
func TestRefresher_Audit_Dedup(t *testing.T) {
	t.Parallel()
	const callers = 8
	f := newAuditedRefresherFixture(t)

	inFlight := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int64
	f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).
		DoAndReturn(func(context.Context, string, string) (*upstream.Tokens, error) {
			if calls.Add(1) == 1 {
				close(inFlight)
			}
			<-release
			return &upstream.Tokens{AccessToken: "new-access", RefreshToken: "new-refresh",
				ExpiresAt: time.Now().Add(time.Hour)}, nil
		}).AnyTimes()

	var entered atomic.Int64
	var wg sync.WaitGroup
	errs := make([]error, callers)
	call := func(i int) {
		defer wg.Done()
		entered.Add(1)
		_, errs[i] = f.refresher.RefreshAndStore(context.Background(), refreshAuditSession, f.row)
	}
	wg.Add(callers)
	go call(0)
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the leader to reach the provider")
	}
	for i := 1; i < callers; i++ {
		go call(i)
	}
	require.Eventually(t, func() bool { return entered.Load() == callers }, 5*time.Second, time.Millisecond)
	// The leader holds the singleflight key until release; give the followers
	// a moment to join it.
	time.Sleep(100 * time.Millisecond)
	close(release)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the callers")
	}

	for i, err := range errs {
		require.NoError(t, err, "caller %d", i)
	}
	require.Equal(t, int64(1), calls.Load(), "the callers share one upstream refresh")
	events := f.log.events(t)
	require.Len(t, events, 1, "one event for the one upstream refresh")
	assert.Equal(t, audit.EventTypeAuthServerUpstreamTokenRefresh, events[0]["type"])
	assert.Equal(t, audit.OutcomeSuccess, events[0]["outcome"])
}

func TestUpstreamAudit_Revoked(t *testing.T) {
	t.Parallel()

	wantSubjects := map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
		coreaudit.SubjectKeyUserID:        guardUserID,
		coreaudit.SubjectKeyIssuer:        testIssuer,
		coreaudit.SubjectKeyClientID:      testClientID,
	}
	tests := []struct {
		name     string
		subject  string
		provider string
		// rejected marks a refusal after a confirmed IdP rejection.
		rejected    bool
		ok          bool
		wantOutcome string
		wantReason  string
		wantTarget  map[string]any
	}{
		{
			name: "revoked", subject: guardUserID, ok: true, wantOutcome: audit.OutcomeSuccess,
			wantReason: "upstream_credential_unusable",
			wantTarget: map[string]any{"type": "grant", "id": guardTestRequestID},
		},
		{
			name: "revocation failed", subject: guardUserID, ok: false, wantOutcome: audit.OutcomeError,
			wantReason: "upstream_credential_unusable",
			wantTarget: map[string]any{"type": "grant", "id": guardTestRequestID},
		},
		{
			name: "revoked for one provider names it", subject: guardUserID, provider: "idp", ok: true,
			wantOutcome: audit.OutcomeSuccess, wantReason: "upstream_credential_unusable",
			wantTarget: map[string]any{"type": "grant", "id": guardTestRequestID, "upstream_provider": "idp"},
		},
		{
			name: "revoked after a confirmed IdP rejection", subject: guardUserID, provider: "idp", rejected: true, ok: true,
			wantOutcome: audit.OutcomeSuccess, wantReason: "upstream_refresh_rejected",
			wantTarget: map[string]any{"type": "grant", "id": guardTestRequestID, "upstream_provider": "idp"},
		},
		{name: "session without a user writes nothing", subject: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			auditor, log := newBufferedAuditAuditor(t)
			a := upstreamAudit{auditor: auditor, issuer: testIssuer}

			a.revoked(context.Background(), guardRequestFor(tt.subject, guardTestTSID),
				&refusal{provider: tt.provider, revoke: true, rejected: tt.rejected}, tt.ok)

			events := log.events(t)
			if tt.wantOutcome == "" {
				assert.Empty(t, events)
				return
			}
			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerGrantRevoke, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantTarget, event["target"],
				"the target names the grant and, for a provider-scoped revocation, the provider")
			assert.Equal(t, wantSubjects, event["subjects"], "the actor is the grant's user acting through its client")
			extra, ok := event["metadata"].(map[string]any)["extra"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason],
				"the reason says whether the IdP rejected the refresh, whatever the outcome")
		})
	}

	t.Run("no auditor writes nothing", func(t *testing.T) {
		t.Parallel()
		assert.NotPanics(t, func() {
			upstreamAudit{}.revoked(context.Background(), guardRequestFor(guardUserID, guardTestTSID),
				&refusal{provider: "idp", revoke: true}, true)
			upstreamAudit{}.refreshed(context.Background(), "tsid", &storage.UpstreamTokens{UserID: "u"}, nil)
		})
	})
}

// TestUpstreamAudit_Refreshed_NoUser pins that an upstream refresh of a row
// with no user writes nothing, whatever its outcome, since there is no actor
// to name.
func TestUpstreamAudit_Refreshed_NoUser(t *testing.T) {
	t.Parallel()

	for name, err := range map[string]error{
		"success":  nil,
		"rejected": fmt.Errorf("refresh: %w", upstream.ErrGrantRejected),
		"failed":   errors.New("dial tcp: connection refused"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auditor, log := newBufferedAuditAuditor(t)
			a := upstreamAudit{auditor: auditor, issuer: testIssuer}

			a.refreshed(context.Background(), refreshAuditSession,
				&storage.UpstreamTokens{ProviderID: "github", ClientID: testClientID}, err)

			assert.Empty(t, log.events(t))
		})
	}
}

// TestRefresher_Audit_RotatedElsewhere pins that an IdP rejection of a
// refresh token another replica already rotated writes no event: the winning
// replica wrote its own, and this rejection is the expected answer to the
// losing redemption.
func TestRefresher_Audit_RotatedElsewhere(t *testing.T) {
	t.Parallel()
	f := newAuditedRefresherFixture(t)
	winner := *f.row
	winner.AccessToken = "winner-access-token-value"
	winner.RefreshToken = "winner-refresh-token-value"
	winner.ExpiresAt = time.Now().Add(time.Hour)
	f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).
		DoAndReturn(func(ctx context.Context, _, _ string) (*upstream.Tokens, error) {
			// Another replica redeems the same refresh token first and
			// stores its rotation, so the IdP rejects this redemption.
			require.NoError(t, f.refresher.storage.StoreUpstreamTokens(ctx, refreshAuditSession, "github", &winner))
			return nil, fmt.Errorf("refresh: %w", upstream.ErrGrantRejected)
		})

	got, err := f.refresher.RefreshAndStore(context.Background(), refreshAuditSession, f.row)
	require.NoError(t, err)
	assert.Equal(t, winner.RefreshToken, got.RefreshToken, "the caller gets the winning replica's row")
	assert.Empty(t, f.log.events(t), "the losing redemption writes no event")
}

// TestUpstreamRefreshGuard_Audit pins that the guard writes a grant.revoke
// event only for a refusal that revokes the grant.
func TestUpstreamRefreshGuard_Audit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// refreshToken is the expired row's upstream refresh token. Without
		// one the credential is dead and the guard revokes the grant.
		refreshToken string
		refreshErr   error
		refreshes    int
		wantRevoke   bool
	}{
		{
			name:         "refusal after an IdP rejection does not revoke and writes nothing",
			refreshToken: "upstream-refresh",
			refreshErr:   fmt.Errorf("upstream token refresh failed: %w", upstream.ErrGrantRejected),
			refreshes:    1,
		},
		{
			name:       "refusal without a refresh token revokes and writes one event",
			wantRevoke: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })
			require.NoError(t, stor.StoreUpstreamTokens(ctx, guardTestTSID, "idp",
				guardTestRow(time.Now().Add(-time.Minute), tt.refreshToken)))
			req := guardTestRequest(guardTestTSID, "refresh_token")
			require.NoError(t, stor.CreateRefreshTokenSession(ctx, "rt-sig", "at-sig", req))
			require.NoError(t, stor.CreateAccessTokenSession(ctx, "at-sig", req))

			refresher := storagemocks.NewMockUpstreamTokenRefresher(gomock.NewController(t))
			refresher.EXPECT().RefreshAndStore(gomock.Any(), guardTestTSID, gomock.Any()).
				Times(tt.refreshes).Return(nil, tt.refreshErr)
			guard, err := newUpstreamRefreshGuard(stor, refresher, []string{"idp"})
			require.NoError(t, err)
			guard.recheckDelay = 0
			auditor, log := newBufferedAuditAuditor(t)
			guard.audit = upstreamAudit{auditor: auditor, issuer: testIssuer}

			require.ErrorIs(t, guard.HandleTokenEndpointRequest(ctx, req), oauth2.ErrInvalidGrant)

			_, rtErr := stor.GetRefreshTokenSession(ctx, "rt-sig", nil)
			revokes := eventsOfType(log.events(t), audit.EventTypeAuthServerGrantRevoke)
			if !tt.wantRevoke {
				require.NoError(t, rtErr, "the refusal must not revoke the refresh token")
				assert.Empty(t, revokes, "a refusal that does not revoke writes no grant.revoke event")
				return
			}
			require.Error(t, rtErr, "the refusal must revoke the refresh token")
			require.Len(t, revokes, 1)
			assert.Equal(t, audit.OutcomeSuccess, revokes[0]["outcome"])
			assert.Equal(t, map[string]any{"type": "grant", "id": guardTestRequestID, "upstream_provider": "idp"},
				revokes[0]["target"])
			extra, ok := revokes[0]["metadata"].(map[string]any)["extra"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "upstream_credential_unusable", extra[coreaudit.MetadataExtraKeyReason],
				"a missing refresh token is not an IdP rejection")
		})
	}
}

// retrieveError returns a token endpoint answer with status and OAuth error
// code, as the upstream provider wraps it.
func retrieveError(status int, code string) error {
	return fmt.Errorf("token request failed: %w", &xoauth2.RetrieveError{
		Response:  &http.Response{StatusCode: status, Status: http.StatusText(status)},
		ErrorCode: code,
	})
}

// casOverrideStorage is upstream token storage whose compare-and-swap is cas.
type casOverrideStorage struct {
	storage.UpstreamTokenStorage
	cas func(inner storage.UpstreamTokenStorage, sessionID, providerID string) error
}

func (s *casOverrideStorage) CompareAndSwapUpstreamTokens(
	_ context.Context, sessionID, providerID, _ string, _ *storage.UpstreamTokens,
) error {
	return s.cas(s.UpstreamTokenStorage, sessionID, providerID)
}

// TestRefresher_Audit_StoreOutcomes pins that a refresh the IdP answered is
// written as a success only when the session then holds usable refreshed
// tokens: stored, or not stored while the old refresh token is still valid.
// A rotated refresh token that cannot be stored, or a lost race with no usable
// winner, is an error with reason storage_error, and a race another replica
// won writes nothing here, since the winner wrote its own event.
func TestRefresher_Audit_StoreOutcomes(t *testing.T) {
	t.Parallel()

	storeErr := errors.New("storage unavailable")
	tests := []struct {
		name string
		// rotate makes the IdP rotate the refresh token.
		rotate bool
		cas    func(inner storage.UpstreamTokenStorage, sessionID, providerID string) error
		// wantOutcome is the event's outcome, or empty for no event.
		wantOutcome string
		wantReason  any
		wantErr     bool
	}{
		{
			name:        "stored",
			rotate:      true,
			cas:         func(storage.UpstreamTokenStorage, string, string) error { return nil },
			wantOutcome: audit.OutcomeSuccess,
		},
		{
			name:        "not stored, old refresh token still valid",
			cas:         func(storage.UpstreamTokenStorage, string, string) error { return storeErr },
			wantOutcome: audit.OutcomeSuccess,
		},
		{
			name:        "rotated refresh token not stored",
			rotate:      true,
			cas:         func(storage.UpstreamTokenStorage, string, string) error { return storeErr },
			wantOutcome: audit.OutcomeError,
			wantReason:  "storage_error",
			wantErr:     true,
		},
		{
			name:   "another replica won the race",
			rotate: true,
			cas: func(inner storage.UpstreamTokenStorage, sessionID, providerID string) error {
				winner := &storage.UpstreamTokens{
					ProviderID: providerID, AccessToken: "winner-access-token-value", RefreshToken: "winner-refresh-token-value",
					ExpiresAt: time.Now().Add(time.Hour), SessionExpiresAt: time.Now().Add(time.Hour),
					UserID: refreshAuditUser, UpstreamSubject: "upstream-subject", ClientID: testClientID,
				}
				if err := inner.StoreUpstreamTokens(context.Background(), sessionID, providerID, winner); err != nil {
					return err
				}
				return storage.ErrConcurrentRefresh
			},
		},
		{
			// The re-read finds the old, still expired row.
			name:        "lost race with no usable winner",
			rotate:      true,
			cas:         func(storage.UpstreamTokenStorage, string, string) error { return storage.ErrConcurrentRefresh },
			wantOutcome: audit.OutcomeError,
			wantReason:  "storage_error",
			wantErr:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newAuditedRefresherFixture(t)
			f.refresher.storage = &casOverrideStorage{UpstreamTokenStorage: f.refresher.storage, cas: tt.cas}
			newTokens := &upstream.Tokens{AccessToken: "new-access-token-value", ExpiresAt: time.Now().Add(time.Hour)}
			if tt.rotate {
				newTokens.RefreshToken = "new-refresh-token-value"
			}
			f.provider.EXPECT().RefreshTokens(gomock.Any(), f.row.RefreshToken, f.row.UpstreamSubject).Return(newTokens, nil)

			ctx := coreaudit.ContextWithRequestID(context.Background(), "refresh-request")
			_, err := f.refresher.RefreshAndStore(ctx, refreshAuditSession, f.row)
			assert.Equal(t, tt.wantErr, err != nil, "refresh error: %v", err)

			events := f.log.events(t)
			if tt.wantOutcome == "" {
				assert.Empty(t, events, f.log.String())
				return
			}
			require.Len(t, events, 1, f.log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerUpstreamTokenRefresh, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			extra, ok := event["metadata"].(map[string]any)["extra"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{"type": "upstream_session", "id": refreshAuditSession, "upstream_provider": "github"},
				event["target"])
			audittest.NewChecker(audittest.WithSecrets(
				"old-access-token-value", "old-refresh-token-value", "new-access-token-value", "new-refresh-token-value",
			)).AssertConforms(t, []byte(f.log.String()))
		})
	}
}
