// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstreamtoken

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	storagemocks "github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

func TestInProcessService_GetValidTokens(t *testing.T) {
	t.Parallel()

	validTokens := &storage.UpstreamTokens{
		ProviderID:      "github",
		AccessToken:     "valid-access-token",
		RefreshToken:    "refresh-token",
		IDToken:         "valid-id-token",
		ExpiresAt:       time.Now().Add(1 * time.Hour),
		UserID:          "user-1",
		UpstreamSubject: "sub-1",
		ClientID:        "client-1",
	}

	expiredTokens := &storage.UpstreamTokens{
		ProviderID:      "github",
		AccessToken:     "expired-access-token",
		RefreshToken:    "refresh-token",
		IDToken:         "login-id-token",
		ExpiresAt:       time.Now().Add(-1 * time.Hour),
		UserID:          "user-1",
		UpstreamSubject: "sub-1",
		ClientID:        "client-1",
	}

	expiredNoRefresh := &storage.UpstreamTokens{
		ProviderID:      "github",
		AccessToken:     "expired-access-token",
		RefreshToken:    "",
		ExpiresAt:       time.Now().Add(-1 * time.Hour),
		UserID:          "user-1",
		UpstreamSubject: "sub-1",
		ClientID:        "client-1",
	}

	refreshedTokens := &storage.UpstreamTokens{
		ProviderID:      "github",
		AccessToken:     "new-access-token",
		RefreshToken:    "new-refresh-token",
		ExpiresAt:       time.Now().Add(1 * time.Hour),
		UserID:          "user-1",
		UpstreamSubject: "sub-1",
		ClientID:        "client-1",
	}

	tests := []struct {
		name           string
		sessionID      string
		setupStorage   func(*storagemocks.MockUpstreamTokenStorage)
		setupRefresher func(*storagemocks.MockUpstreamTokenRefresher)
		wantToken      string
		wantIDToken    string
		wantErr        error
		wantAnyErr     bool // expect an error but not a specific sentinel
	}{
		{
			name:      "valid tokens returned directly",
			sessionID: "session-1",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "default").
					Return(validTokens, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantToken:      "valid-access-token",
			wantIDToken:    "valid-id-token",
		},
		{
			// The refresh response omits id_token (refreshedTokens has none), so
			// the original login ID token must be carried through (OIDC §12.2).
			name:      "expired tokens refreshed via storage ErrExpired",
			sessionID: "session-2",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-2", "default").
					Return(expiredTokens, storage.ErrExpired)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-2", expiredTokens).
					Return(refreshedTokens, nil)
			},
			wantToken:   "new-access-token",
			wantIDToken: "login-id-token",
		},
		{
			name:      "expired tokens refreshed via IsExpired check",
			sessionID: "session-3",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				// Storage returns expired tokens without error (defense in depth path)
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-3", "default").
					Return(expiredTokens, nil)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-3", expiredTokens).
					Return(refreshedTokens, nil)
			},
			wantToken:   "new-access-token",
			wantIDToken: "login-id-token",
		},
		{
			name:      "session not found",
			sessionID: "session-4",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-4", "default").
					Return(nil, storage.ErrNotFound)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantErr:        ErrSessionNotFound,
		},
		{
			name:      "expired with no refresh token",
			sessionID: "session-5",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-5", "default").
					Return(expiredNoRefresh, storage.ErrExpired)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantErr:        ErrNoRefreshToken,
		},
		{
			name:      "refresh fails",
			sessionID: "session-6",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-6", "default").
					Return(expiredTokens, storage.ErrExpired)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-6", expiredTokens).
					Return(nil, errors.New("upstream IDP unavailable"))
			},
			wantErr: ErrRefreshFailed,
		},
		{
			name:      "storage error propagated",
			sessionID: "session-7",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-7", "default").
					Return(nil, errors.New("redis connection lost"))
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantAnyErr:     true,
		},
		{
			name:      "ErrExpired with nil tokens returns ErrNoRefreshToken",
			sessionID: "session-8",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-8", "default").
					Return(nil, storage.ErrExpired)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantErr:        ErrNoRefreshToken,
		},
		{
			name:      "invalid binding returns ErrInvalidBinding",
			sessionID: "session-9",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-9", "default").
					Return(nil, storage.ErrInvalidBinding)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantErr:        ErrInvalidBinding,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
			mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)

			tt.setupStorage(mockStorage)
			tt.setupRefresher(mockRefresher)

			svc := NewInProcessService(mockStorage, mockRefresher)

			cred, err := svc.GetValidTokens(context.Background(), tt.sessionID, "default")

			if tt.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, cred)
				return
			}
			if tt.wantAnyErr {
				require.Error(t, err)
				assert.Nil(t, cred)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, cred)
			assert.Equal(t, tt.wantToken, cred.AccessToken)
			assert.Equal(t, tt.wantIDToken, cred.IDToken)
		})
	}
}

// TestInProcessService_NilRefresher verifies the documented nil-refresher
// constructor path: when refresh is intentionally not configured, expired
// tokens with a refresh token still return ErrNoRefreshToken (not a panic).
func TestInProcessService_NilRefresher(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	expiredTokens := &storage.UpstreamTokens{
		AccessToken:  "expired-access-token",
		RefreshToken: "has-refresh-token",
		ExpiresAt:    time.Now().Add(-1 * time.Hour),
	}

	mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
	mockStorage.EXPECT().
		GetUpstreamTokens(gomock.Any(), "session-1", "default").
		Return(expiredTokens, storage.ErrExpired)

	svc := NewInProcessService(mockStorage, nil)

	cred, err := svc.GetValidTokens(context.Background(), "session-1", "default")

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNoRefreshToken)
	assert.Nil(t, cred)
}

func TestInProcessService_GetAllUpstreamCredentials(t *testing.T) {
	t.Parallel()

	freshTokens := &storage.UpstreamTokens{
		ProviderID:  "github",
		AccessToken: "github-access-token",
		IDToken:     "github-id-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	freshTokens2 := &storage.UpstreamTokens{
		ProviderID:  "atlassian",
		AccessToken: "atlassian-access-token",
		IDToken:     "atlassian-id-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	expiredTokens := &storage.UpstreamTokens{
		ProviderID:   "github",
		AccessToken:  "expired-github-token",
		RefreshToken: "github-refresh-token",
		IDToken:      "github-id-token",
		ExpiresAt:    time.Now().Add(-1 * time.Hour),
	}
	expiredTokensAtlassian := &storage.UpstreamTokens{
		ProviderID:   "atlassian",
		AccessToken:  "expired-atlassian-token",
		RefreshToken: "atlassian-refresh-token",
		ExpiresAt:    time.Now().Add(-1 * time.Hour),
	}
	refreshedTokens := &storage.UpstreamTokens{
		ProviderID:  "github",
		AccessToken: "new-github-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	refreshedTokensWithID := &storage.UpstreamTokens{
		ProviderID:  "github",
		AccessToken: "new-github-token",
		IDToken:     "rotated-github-id-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}

	tests := []struct {
		name           string
		sessionID      string
		setupStorage   func(*storagemocks.MockUpstreamTokenStorage)
		setupRefresher func(*storagemocks.MockUpstreamTokenRefresher)
		wantResult     map[string]UpstreamCredential
		wantFailed     []string
		wantErr        bool
	}{
		{
			name:      "all fresh tokens returned directly with IDs",
			sessionID: "session-1",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-1").
					Return(map[string]*storage.UpstreamTokens{
						"github":    freshTokens,
						"atlassian": freshTokens2,
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult: map[string]UpstreamCredential{
				"github":    {AccessToken: "github-access-token", IDToken: "github-id-token"},
				"atlassian": {AccessToken: "atlassian-access-token", IDToken: "atlassian-id-token"},
			},
		},
		{
			name:      "mixed fresh and expired with successful refresh carries ID token through",
			sessionID: "session-2",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-2").
					Return(map[string]*storage.UpstreamTokens{
						"atlassian": freshTokens2,
						"github":    expiredTokens,
					}, nil)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-2", expiredTokens).
					Return(refreshedTokens, nil)
			},
			wantResult: map[string]UpstreamCredential{
				"atlassian": {AccessToken: "atlassian-access-token", IDToken: "atlassian-id-token"},
				"github":    {AccessToken: "new-github-token", IDToken: "github-id-token"},
			},
		},
		{
			// When the refresh response rotates the id_token (OIDC §12.2), the
			// refreshed ID token must be preferred over the original login one.
			name:      "expired refresh that rotates id_token prefers refreshed ID token",
			sessionID: "session-11",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-11").
					Return(map[string]*storage.UpstreamTokens{
						"github": expiredTokens,
					}, nil)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-11", expiredTokens).
					Return(refreshedTokensWithID, nil)
			},
			wantResult: map[string]UpstreamCredential{
				"github": {AccessToken: "new-github-token", IDToken: "rotated-github-id-token"},
			},
		},
		{
			name:      "expired refresh fails reports provider in failed slice",
			sessionID: "session-3",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-3").
					Return(map[string]*storage.UpstreamTokens{
						"github": expiredTokens,
					}, nil)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-3", expiredTokens).
					Return(nil, errors.New("upstream IDP unavailable"))
			},
			wantResult: map[string]UpstreamCredential{},
			wantFailed: []string{"github"},
		},
		{
			name:      "multiple providers both fail refresh — all reported in failed slice",
			sessionID: "session-3b",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-3b").
					Return(map[string]*storage.UpstreamTokens{
						"github":    expiredTokens,
						"atlassian": expiredTokensAtlassian,
					}, nil)
			},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-3b", expiredTokens).
					Return(nil, errors.New("github IDP unavailable"))
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-3b", expiredTokensAtlassian).
					Return(nil, errors.New("atlassian IDP unavailable"))
			},
			wantResult: map[string]UpstreamCredential{},
			wantFailed: []string{"github", "atlassian"},
		},
		{
			name:      "empty session returns empty map",
			sessionID: "session-4",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-4").
					Return(map[string]*storage.UpstreamTokens{}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult:     map[string]UpstreamCredential{},
		},
		{
			name:      "storage error propagated",
			sessionID: "session-5",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-5").
					Return(nil, errors.New("redis connection lost"))
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantErr:        true,
		},
		{
			name:      "nil tokens entry skipped",
			sessionID: "session-6",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-6").
					Return(map[string]*storage.UpstreamTokens{
						"github":    freshTokens,
						"atlassian": nil,
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult: map[string]UpstreamCredential{
				"github": {AccessToken: "github-access-token", IDToken: "github-id-token"},
			},
		},
		{
			name:      "expired with no refresh token reports provider in failed slice",
			sessionID: "session-7",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-7").
					Return(map[string]*storage.UpstreamTokens{
						"github": {
							ProviderID:   "github",
							AccessToken:  "expired-no-refresh",
							IDToken:      "github-id-token",
							ExpiresAt:    time.Now().Add(-1 * time.Hour),
							RefreshToken: "",
						},
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult:     map[string]UpstreamCredential{},
			wantFailed:     []string{"github"},
		},
		{
			name:      "zero ExpiresAt treated as non-expiring",
			sessionID: "session-8",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-8").
					Return(map[string]*storage.UpstreamTokens{
						"github": {
							ProviderID:  "github",
							AccessToken: "no-expiry-token",
							IDToken:     "github-id-token",
							ExpiresAt:   time.Time{},
						},
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult: map[string]UpstreamCredential{
				"github": {AccessToken: "no-expiry-token", IDToken: "github-id-token"},
			},
		},
		{
			name:      "missing ID token carried through as empty string",
			sessionID: "session-9",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-9").
					Return(map[string]*storage.UpstreamTokens{
						"github": {
							ProviderID:  "github",
							AccessToken: "no-id-token",
							IDToken:     "",
							ExpiresAt:   time.Now().Add(1 * time.Hour),
						},
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult: map[string]UpstreamCredential{
				"github": {AccessToken: "no-id-token", IDToken: ""},
			},
		},
		{
			// All providers have valid access tokens but none have ID tokens.
			// GetAllUpstreamCredentials MUST still return every provider with an
			// empty IDToken field — the decision to project empty ID tokens out
			// of Identity.UpstreamIDTokens is made in the middleware layer
			// (pkg/auth/token.go), not here.
			name:      "all access tokens present with all empty ID tokens returns every provider",
			sessionID: "session-10",
			setupStorage: func(s *storagemocks.MockUpstreamTokenStorage) {
				s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-10").
					Return(map[string]*storage.UpstreamTokens{
						"github": {
							ProviderID:  "github",
							AccessToken: "gh-access",
							IDToken:     "",
							ExpiresAt:   time.Now().Add(1 * time.Hour),
						},
						"atlassian": {
							ProviderID:  "atlassian",
							AccessToken: "atl-access",
							IDToken:     "",
							ExpiresAt:   time.Now().Add(1 * time.Hour),
						},
					}, nil)
			},
			setupRefresher: func(_ *storagemocks.MockUpstreamTokenRefresher) {},
			wantResult: map[string]UpstreamCredential{
				"github":    {AccessToken: "gh-access", IDToken: ""},
				"atlassian": {AccessToken: "atl-access", IDToken: ""},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)

			mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
			mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)

			tt.setupStorage(mockStorage)
			tt.setupRefresher(mockRefresher)

			svc := NewInProcessService(mockStorage, mockRefresher)

			result, failed, err := svc.GetAllUpstreamCredentials(context.Background(), tt.sessionID)

			if tt.wantErr {
				require.Error(t, err)
				assert.Nil(t, result)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantResult, result)
			assert.ElementsMatch(t, tt.wantFailed, slices.Collect(maps.Keys(failed)))
		})
	}
}

// TestInProcessService_SessionReadsWaitForRefreshAfterCancellation verifies
// that both single and bulk session reads wait for an in-flight refresh and
// return the refreshed credential even after the caller cancels.
func TestInProcessService_SessionReadsWaitForRefreshAfterCancellation(t *testing.T) {
	t.Parallel()

	const sessionID = "session-1"
	reads := map[string]func(context.Context, *InProcessService) (*UpstreamCredential, error){
		"single": func(ctx context.Context, svc *InProcessService) (*UpstreamCredential, error) {
			return svc.GetValidTokens(ctx, sessionID, readerProvider)
		},
		"bulk": func(ctx context.Context, svc *InProcessService) (*UpstreamCredential, error) {
			creds, failed, err := svc.GetAllUpstreamCredentials(ctx, sessionID)
			if err != nil {
				return nil, err
			}
			cred := creds[readerProvider]
			return &cred, failed[readerProvider]
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				stor := storage.NewMemoryStorage()
				t.Cleanup(func() { _ = stor.Close() })
				expired := readerRow(readerUser, time.Now().Add(-time.Hour))
				require.NoError(t, stor.StoreUpstreamTokens(ctx, sessionID, readerProvider, expired))

				started := make(chan struct{})
				release := make(chan struct{})
				refreshed := readerRow(readerUser, time.Now().Add(time.Hour))
				refreshed.AccessToken = "new-access"
				refresher := storagemocks.NewMockUpstreamTokenRefresher(gomock.NewController(t))
				refresher.EXPECT().RefreshAndStore(ctx, sessionID, expired).
					DoAndReturn(func(context.Context, string, *storage.UpstreamTokens) (*storage.UpstreamTokens, error) {
						close(started)
						<-release
						return refreshed, nil
					})
				svc := NewInProcessService(stor, refresher)
				done := make(chan struct{})
				var cred *UpstreamCredential
				var err error
				go func() {
					defer close(done)
					cred, err = read(ctx, svc)
				}()

				<-started
				cancel()
				synctest.Wait()
				select {
				case <-done:
					t.Error("session read returned before refresh finished")
				default:
				}

				close(release)
				<-done
				require.NoError(t, err)
				require.NotNil(t, cred)
				assert.Equal(t, refreshed.AccessToken, cred.AccessToken)
			})
		})
	}
}

// TestInProcessService_GetAllUpstreamCredentials_NilRefresher verifies that
// when the refresher is nil, expired tokens in the bulk path are omitted
// (not panicking).
func TestInProcessService_GetAllUpstreamCredentials_NilRefresher(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)

	mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
	mockStorage.EXPECT().
		GetAllUpstreamTokens(gomock.Any(), "session-1").
		Return(map[string]*storage.UpstreamTokens{
			"github": {
				ProviderID:   "github",
				AccessToken:  "expired-token",
				RefreshToken: "has-refresh",
				IDToken:      "github-id-token",
				ExpiresAt:    time.Now().Add(-1 * time.Hour),
			},
		}, nil)

	svc := NewInProcessService(mockStorage, nil)

	result, failed, err := svc.GetAllUpstreamCredentials(context.Background(), "session-1")

	require.NoError(t, err)
	assert.Equal(t, map[string]UpstreamCredential{}, result)
	require.Len(t, failed, 1)
	assert.ErrorIs(t, failed["github"], ErrNoRefreshToken)
}

// TestInProcessService_RefreshOnExpiredIDToken covers the ID-token staleness
// trigger on both read paths. Each case performs one read per entry
// in rows; the refresher mock fails the test on any refresh it did not expect.
func TestInProcessService_RefreshOnExpiredIDToken(t *testing.T) {
	t.Parallel()

	expiredIDToken := signedIDToken(t, time.Now().Add(-10*time.Minute))
	freshIDToken := signedIDToken(t, time.Now().Add(time.Hour))
	rotatedIDToken := signedIDToken(t, time.Now().Add(time.Hour))

	staleRow := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "valid-access-token",
		RefreshToken: "refresh-token",
		IDToken:      expiredIDToken,
		ExpiresAt:    time.Now().Add(30 * time.Minute),
	}
	staleRowNoRefresh := &storage.UpstreamTokens{
		ProviderID:  "entra",
		AccessToken: "valid-access-token",
		IDToken:     expiredIDToken,
		ExpiresAt:   time.Now().Add(30 * time.Minute),
	}
	freshRow := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "valid-access-token",
		RefreshToken: "refresh-token",
		IDToken:      freshIDToken,
		ExpiresAt:    time.Now().Add(30 * time.Minute),
	}
	rotatedRow := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "new-access-token",
		RefreshToken: "refresh-token",
		IDToken:      rotatedIDToken,
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	// What the refresher persists when the provider omits id_token: the
	// expired login ID token is carried forward alongside a new access token.
	carriedForwardRow := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "new-access-token",
		RefreshToken: "refresh-token",
		IDToken:      expiredIDToken,
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	// The original #6237 shape: both tokens expired, so the access-token
	// trigger refreshes and the provider omits id_token.
	bothExpiredRow := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "expired-access-token",
		RefreshToken: "refresh-token",
		IDToken:      expiredIDToken,
		ExpiresAt:    time.Now().Add(-time.Minute),
	}

	tests := []struct {
		name           string
		rows           []*storage.UpstreamTokens
		setupRefresher func(*storagemocks.MockUpstreamTokenRefresher)
		want           []UpstreamCredential
	}{
		{
			name: "expired ID token triggers one refresh and returns the rotated ID token",
			rows: []*storage.UpstreamTokens{staleRow},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-1", staleRow).
					Return(rotatedRow, nil).Times(1)
			},
			want: []UpstreamCredential{{AccessToken: "new-access-token", IDToken: rotatedIDToken}},
		},
		{
			name:           "no refresh token returns the stored expired ID token without refreshing",
			rows:           []*storage.UpstreamTokens{staleRowNoRefresh},
			setupRefresher: func(*storagemocks.MockUpstreamTokenRefresher) {},
			want:           []UpstreamCredential{{AccessToken: "valid-access-token", IDToken: expiredIDToken}},
		},
		{
			name: "omitted id_token is carried forward and not refreshed again before access-token expiry",
			rows: []*storage.UpstreamTokens{staleRow, carriedForwardRow},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-1", staleRow).
					Return(carriedForwardRow, nil).Times(1)
			},
			want: []UpstreamCredential{
				{AccessToken: "new-access-token", IDToken: expiredIDToken},
				{AccessToken: "new-access-token", IDToken: expiredIDToken},
			},
		},
		{
			name: "expired access token with omitted id_token carries it forward and suppresses the ID-token trigger",
			rows: []*storage.UpstreamTokens{bothExpiredRow, carriedForwardRow},
			setupRefresher: func(r *storagemocks.MockUpstreamTokenRefresher) {
				r.EXPECT().RefreshAndStore(gomock.Any(), "session-1", bothExpiredRow).
					Return(carriedForwardRow, nil).Times(1)
			},
			want: []UpstreamCredential{
				{AccessToken: "new-access-token", IDToken: expiredIDToken},
				{AccessToken: "new-access-token", IDToken: expiredIDToken},
			},
		},
		{
			name:           "unexpired ID token does not trigger a refresh",
			rows:           []*storage.UpstreamTokens{freshRow},
			setupRefresher: func(*storagemocks.MockUpstreamTokenRefresher) {},
			want:           []UpstreamCredential{{AccessToken: "valid-access-token", IDToken: freshIDToken}},
		},
	}

	readers := []struct {
		name string
		read func(t *testing.T, svc *InProcessService) UpstreamCredential
		// expect registers the storage call for a single read returning row.
		expect func(s *storagemocks.MockUpstreamTokenStorage, row *storage.UpstreamTokens) *gomock.Call
	}{
		{
			name: "GetValidTokens",
			read: func(t *testing.T, svc *InProcessService) UpstreamCredential {
				t.Helper()
				cred, err := svc.GetValidTokens(context.Background(), "session-1", "entra")
				require.NoError(t, err)
				require.NotNil(t, cred)
				return *cred
			},
			expect: func(s *storagemocks.MockUpstreamTokenStorage, row *storage.UpstreamTokens) *gomock.Call {
				return s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").Return(row, nil)
			},
		},
		{
			name: "GetAllUpstreamCredentials",
			read: func(t *testing.T, svc *InProcessService) UpstreamCredential {
				t.Helper()
				creds, failed, err := svc.GetAllUpstreamCredentials(context.Background(), "session-1")
				require.NoError(t, err)
				assert.Empty(t, failed)
				require.Contains(t, creds, "entra")
				return creds["entra"]
			},
			expect: func(s *storagemocks.MockUpstreamTokenStorage, row *storage.UpstreamTokens) *gomock.Call {
				return s.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-1").
					Return(map[string]*storage.UpstreamTokens{"entra": row}, nil)
			},
		},
	}

	for _, tt := range tests {
		for _, rd := range readers {
			t.Run(tt.name+"/"+rd.name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)
				mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
				allowRowIDResolution(mockStorage)
				mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)

				calls := make([]any, 0, len(tt.rows))
				for _, row := range tt.rows {
					calls = append(calls, rd.expect(mockStorage, row).Times(1))
				}
				gomock.InOrder(calls...)
				tt.setupRefresher(mockRefresher)

				svc := NewInProcessService(mockStorage, mockRefresher)

				for i := range tt.rows {
					assert.Equal(t, tt.want[i], rd.read(t, svc), "read %d", i)
				}
			})
		}
	}
}

// signedIDToken returns a JWT whose only claim is exp. The signature is
// irrelevant: the service reads exp without verifying it.
func signedIDToken(t *testing.T, exp time.Time) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": exp.Unix()}).
		SignedString([]byte("test-key"))
	require.NoError(t, err)
	return tok
}

// TestInProcessService_IDTokenRefreshFailure covers a failed refresh triggered
// by an expired ID token while the access token is still valid. A transient
// failure returns the stored credential and backs off (for the backoff, capped
// at access-token expiry); a failure that removed the row is fatal; a failure
// caused by the caller's own context ending records no backoff. The recorded
// window is inspected directly, since waiting out the real backoff in a test is
// impractical.
func TestInProcessService_IDTokenRefreshFailure(t *testing.T) {
	t.Parallel()

	expiredIDToken := signedIDToken(t, time.Now().Add(-10*time.Minute))
	soon := time.Now().Add(20 * time.Second)

	tests := []struct {
		name      string
		expiresAt time.Time
		cancelCtx bool
		// reRead is the storage re-read result after the failure; nil means no
		// re-read is expected.
		reRead       func(*storagemocks.MockUpstreamTokenStorage, *storage.UpstreamTokens)
		wantErr      bool
		wantSuppress bool
		wantUntil    func(before time.Time) time.Time
		wantWithin   time.Duration
	}{
		{
			name:      "transient failure with long-lived access token backs off for the backoff only",
			expiresAt: time.Now().Add(30 * time.Minute),
			reRead: func(s *storagemocks.MockUpstreamTokenStorage, row *storage.UpstreamTokens) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").Return(row, nil)
			},
			wantSuppress: true,
			wantUntil:    func(before time.Time) time.Time { return before.Add(idTokenRefreshFailureBackoff) },
			wantWithin:   time.Second,
		},
		{
			name:      "transient failure with access token expiring within backoff backs off until access-token expiry",
			expiresAt: soon,
			reRead: func(s *storagemocks.MockUpstreamTokenStorage, row *storage.UpstreamTokens) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").Return(row, nil)
			},
			wantSuppress: true,
			wantUntil:    func(time.Time) time.Time { return soon },
		},
		{
			name:      "failure that removed the row is fatal and records no backoff",
			expiresAt: time.Now().Add(30 * time.Minute),
			reRead: func(s *storagemocks.MockUpstreamTokenStorage, _ *storage.UpstreamTokens) {
				s.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").Return(nil, storage.ErrNotFound)
			},
			wantErr: true,
		},
		{
			name:      "failure after the caller's context ended returns stored tokens without backoff",
			expiresAt: time.Now().Add(30 * time.Minute),
			cancelCtx: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
			mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)
			mockRefresher.EXPECT().RefreshAndStore(gomock.Any(), "session-1", gomock.Any()).
				Return(nil, errors.New("upstream unavailable"))

			row := &storage.UpstreamTokens{
				ProviderID:   "entra",
				AccessToken:  "valid-access-token",
				RefreshToken: "refresh-token",
				IDToken:      expiredIDToken,
				ExpiresAt:    tt.expiresAt,
			}
			if tt.reRead != nil {
				tt.reRead(mockStorage, row)
			}
			mockStorage.EXPECT().ResolveUpstreamTokenRowID(gomock.Any(), "session-1", "entra").
				Return(storage.UpstreamTokenRowID("row-1"), nil).AnyTimes()

			ctx := context.Background()
			if tt.cancelCtx {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}

			svc := NewInProcessService(mockStorage, mockRefresher)
			before := time.Now()
			cred, err := svc.refreshForIDToken(ctx, "session-1", "entra", row, true, "")

			if tt.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrRefreshFailed)
				assert.Nil(t, cred)
			} else {
				require.NoError(t, err)
				assert.Equal(t, &UpstreamCredential{AccessToken: "valid-access-token", IDToken: expiredIDToken}, cred)
			}

			key := svc.suppressionKeyFor(context.Background(), "session-1", "entra")
			sup, ok := svc.idTokenSuppressions[key]
			require.Equal(t, tt.wantSuppress, ok)
			if !tt.wantSuppress {
				return
			}
			assert.Equal(t, expiredIDToken, sup.idToken)
			assert.WithinDuration(t, tt.wantUntil(before), sup.until, tt.wantWithin)
			assert.True(t, svc.idTokenRefreshSuppressed(key, expiredIDToken, before),
				"trigger must stay suppressed within the window")
			assert.False(t, svc.idTokenRefreshSuppressed(key, expiredIDToken, sup.until),
				"trigger must fire again once the window has passed")
		})
	}
}

// TestInProcessService_GetAllUpstreamCredentials_IDTokenRefreshRemovedRow
// verifies that when a failed ID-token-triggered refresh removed the row, the
// bulk path reports the provider as failed rather than serving the stale copy.
func TestInProcessService_GetAllUpstreamCredentials_IDTokenRefreshRemovedRow(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	row := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "valid-access-token",
		RefreshToken: "refresh-token",
		IDToken:      signedIDToken(t, time.Now().Add(-10*time.Minute)),
		ExpiresAt:    time.Now().Add(30 * time.Minute),
	}
	mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
	allowRowIDResolution(mockStorage)
	mockStorage.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-1").
		Return(map[string]*storage.UpstreamTokens{"entra": row}, nil)
	mockStorage.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").Return(nil, storage.ErrNotFound)
	mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)
	mockRefresher.EXPECT().RefreshAndStore(gomock.Any(), "session-1", row).
		Return(nil, errors.New("failed to persist rotated upstream refresh token"))

	creds, failed, err := NewInProcessService(mockStorage, mockRefresher).
		GetAllUpstreamCredentials(context.Background(), "session-1")

	require.NoError(t, err)
	assert.Empty(t, creds)
	require.Len(t, failed, 1)
	assert.ErrorIs(t, failed["entra"], ErrRefreshFailed)
}

// warnRecorder is a slog handler that keeps the message of each record at WARN
// or above.
type warnRecorder struct {
	mu   sync.Mutex
	msgs []string
}

func (*warnRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *warnRecorder) WithAttrs([]slog.Attr) slog.Handler     { return r }
func (r *warnRecorder) WithGroup(string) slog.Handler          { return r }
func (r *warnRecorder) Handle(_ context.Context, rec slog.Record) error {
	if rec.Level < slog.LevelWarn {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, rec.Message)
	return nil
}

func (r *warnRecorder) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.msgs)
}

// TestInProcessService_GetAllUpstreamCredentials_ReauthWarningOnlyWhenNotTransient
// pins that a refresh failure that is not transient is logged at WARN as one
// that makes the provider require re-authentication, and a transient one is
// not, both when an expired access token triggered the refresh and when only an
// expired ID token did.
//
//nolint:paralleltest // slog.SetDefault is process-global
func TestInProcessService_GetAllUpstreamCredentials_ReauthWarningOnlyWhenNotTransient(t *testing.T) {
	unavailable := &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}}

	tests := []struct {
		name string
		// accessTokenTTL is the stored access token's remaining lifetime; a
		// negative one makes the access token trigger the refresh, a positive
		// one leaves only the expired ID token to trigger it.
		accessTokenTTL    time.Duration
		refreshTakes      time.Duration
		refreshErr        error
		rowRemoved        bool
		wantReauthWarning bool
	}{
		{
			name:           "expired access token, token endpoint answered 503",
			accessTokenTTL: -time.Hour,
			refreshErr:     unavailable,
		},
		{
			name:              "expired access token, refresh grant rejected",
			accessTokenTTL:    -time.Hour,
			refreshErr:        fmt.Errorf("token refresh: %w", upstream.ErrGrantRejected),
			wantReauthWarning: true,
		},
		{
			name:           "expired ID token, token endpoint answered 503 after the access token expired",
			accessTokenTTL: time.Minute,
			refreshTakes:   2 * time.Minute,
			refreshErr:     unavailable,
		},
		{
			name:              "expired ID token, token endpoint answered 503 and the refresh removed the row",
			accessTokenTTL:    30 * time.Minute,
			refreshErr:        unavailable,
			rowRemoved:        true,
			wantReauthWarning: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &warnRecorder{}
				previous := slog.Default()
				slog.SetDefault(slog.New(rec))
				t.Cleanup(func() { slog.SetDefault(previous) })

				row := &storage.UpstreamTokens{
					ProviderID:   "entra",
					AccessToken:  "access-token",
					RefreshToken: "refresh-token",
					IDToken:      signedIDToken(t, time.Now().Add(-10*time.Minute)),
					ExpiresAt:    time.Now().Add(tt.accessTokenTTL),
				}
				ctrl := gomock.NewController(t)
				mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
				allowRowIDResolution(mockStorage)
				mockStorage.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-1").
					Return(map[string]*storage.UpstreamTokens{"entra": row}, nil)
				if tt.rowRemoved {
					mockStorage.EXPECT().GetUpstreamTokens(gomock.Any(), "session-1", "entra").
						Return(nil, storage.ErrNotFound)
				}
				mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)
				mockRefresher.EXPECT().RefreshAndStore(gomock.Any(), "session-1", row).
					DoAndReturn(func(context.Context, string, *storage.UpstreamTokens) (*storage.UpstreamTokens, error) {
						time.Sleep(tt.refreshTakes)
						return nil, tt.refreshErr
					})

				creds, failed, err := NewInProcessService(mockStorage, mockRefresher).
					GetAllUpstreamCredentials(t.Context(), "session-1")

				require.NoError(t, err)
				assert.Empty(t, creds)
				require.ErrorIs(t, failed["entra"], ErrRefreshFailed)
				require.Equal(t, !tt.wantReauthWarning, IsTransientRefreshFailure(failed["entra"]))
				msgs := rec.messages()
				assert.Contains(t, msgs, "upstream token refresh failed")
				reauth := slices.DeleteFunc(msgs, func(msg string) bool {
					return !strings.Contains(msg, "provider will require re-authentication")
				})
				if tt.wantReauthWarning {
					assert.Len(t, reauth, 1)
				} else {
					assert.Empty(t, reauth)
				}
			})
		})
	}
}

func TestIDTokenExpired(t *testing.T) {
	t.Parallel()

	now := time.Now()
	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "user"}).
		SignedString([]byte("test-key"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		idToken string
		want    bool
	}{
		{name: "empty token is not expired", idToken: "", want: false},
		{name: "unparsable token is not expired", idToken: "not-a-jwt", want: false},
		{name: "token without exp is not expired", idToken: noExp, want: false},
		{name: "exp in the past is expired", idToken: signedIDToken(t, now.Add(-time.Minute)), want: true},
		{
			name:    "exp inside the skew window is expired",
			idToken: signedIDToken(t, now.Add(idTokenExpirySkew-time.Second)),
			want:    true,
		},
		{
			name:    "exp beyond the skew window is not expired",
			idToken: signedIDToken(t, now.Add(idTokenExpirySkew+2*time.Second)),
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, idTokenExpired(tt.idToken, now))
		})
	}
}

// TestInProcessService_IDTokenSuppressionLifecycle pins how suppression entries
// are scoped, bounded, and evicted.
func TestInProcessService_IDTokenSuppressionLifecycle(t *testing.T) {
	t.Parallel()

	newSvc := func() *InProcessService { return NewInProcessService(nil, nil) }
	key := suppressionKey("session-1", "entra")

	t.Run("the key is the storage row, or session and provider when no row resolves", func(t *testing.T) {
		t.Parallel()
		stor := storagemocks.NewMockUpstreamTokenStorage(gomock.NewController(t))
		stor.EXPECT().ResolveUpstreamTokenRowID(gomock.Any(), "session-1", "entra").
			Return(storage.UpstreamTokenRowID("row-1"), nil)
		stor.EXPECT().ResolveUpstreamTokenRowID(gomock.Any(), "session-2", "entra").
			Return(storage.UpstreamTokenRowID(""), storage.ErrNoCanonicalUser)
		svc := NewInProcessService(stor, nil)
		assert.Equal(t, "row\x00row-1", svc.suppressionKeyFor(context.Background(), "session-1", "entra"))
		assert.Equal(t, suppressionKey("session-2", "entra"),
			svc.suppressionKeyFor(context.Background(), "session-2", "entra"))
	})

	t.Run("a rotated ID token is not suppressed", func(t *testing.T) {
		t.Parallel()
		svc := newSvc()
		svc.suppressIDTokenRefresh(key, "old-id-token", time.Now().Add(time.Hour), time.Time{})
		assert.True(t, svc.idTokenRefreshSuppressed(key, "old-id-token", time.Now()))
		assert.False(t, svc.idTokenRefreshSuppressed(key, "rotated-id-token", time.Now()))
	})

	t.Run("an expired entry is dropped on read", func(t *testing.T) {
		t.Parallel()
		svc := newSvc()
		until := time.Now().Add(time.Minute)
		svc.suppressIDTokenRefresh(key, "id-token", until, time.Time{})
		assert.False(t, svc.idTokenRefreshSuppressed(key, "id-token", until))
		assert.NotContains(t, svc.idTokenSuppressions, key)
	})

	t.Run("expired entries are swept on write once the sweep interval has elapsed", func(t *testing.T) {
		t.Parallel()
		svc := newSvc()
		svc.idTokenSuppressions[suppressionKey("session-old", "entra")] = idTokenSuppression{
			idToken: "id-token", until: time.Now().Add(-time.Second),
		}
		svc.suppressIDTokenRefresh(key, "id-token", time.Now().Add(time.Hour), time.Time{})
		assert.NotContains(t, svc.idTokenSuppressions, suppressionKey("session-old", "entra"))
		assert.Contains(t, svc.idTokenSuppressions, key)

		// Within the interval the sweep does not run again.
		svc.idTokenSuppressions[suppressionKey("session-old", "entra")] = idTokenSuppression{
			idToken: "id-token", until: time.Now().Add(-time.Second),
		}
		svc.suppressIDTokenRefresh(suppressionKey("session-2", "entra"), "id-token", time.Now().Add(time.Hour), time.Time{})
		assert.Contains(t, svc.idTokenSuppressions, suppressionKey("session-old", "entra"))
	})

	t.Run("zero access-token expiry falls back to session expiry", func(t *testing.T) {
		t.Parallel()
		svc := newSvc()
		sessionExpiry := time.Now().Add(24 * time.Hour)
		svc.suppressIDTokenRefresh(key, "id-token", time.Time{}, sessionExpiry)
		assert.Equal(t, sessionExpiry, svc.idTokenSuppressions[key].until)
	})

	t.Run("zero access-token and session expiry falls back to the default bound", func(t *testing.T) {
		t.Parallel()
		svc := newSvc()
		before := time.Now()
		svc.suppressIDTokenRefresh(key, "id-token", time.Time{}, time.Time{})
		assert.WithinDuration(t, before.Add(defaultIDTokenSuppression), svc.idTokenSuppressions[key].until, time.Second)
	})
}

// TestInProcessService_ConcurrentIDTokenRefresh exercises the mutex-guarded
// suppression map under concurrent reads and writes; it is meaningful under
// the race detector, which task test enables.
func TestInProcessService_ConcurrentIDTokenRefresh(t *testing.T) {
	t.Parallel()

	expiredIDToken := signedIDToken(t, time.Now().Add(-10*time.Minute))
	ctrl := gomock.NewController(t)
	mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
	allowRowIDResolution(mockStorage)
	mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)

	const workers = 16
	for i := range workers {
		session := fmt.Sprintf("session-%d", i%4)
		mockStorage.EXPECT().GetUpstreamTokens(gomock.Any(), session, "entra").AnyTimes().
			Return(&storage.UpstreamTokens{
				ProviderID:   "entra",
				AccessToken:  "valid-access-token",
				RefreshToken: "refresh-token",
				IDToken:      expiredIDToken,
				ExpiresAt:    time.Now().Add(30 * time.Minute),
			}, nil)
	}
	// The provider omits id_token, so every refresh records a suppression.
	mockRefresher.EXPECT().RefreshAndStore(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, _ string, row *storage.UpstreamTokens) (*storage.UpstreamTokens, error) {
			refreshed := *row
			refreshed.ExpiresAt = time.Now().Add(time.Hour)
			return &refreshed, nil
		})

	svc := NewInProcessService(mockStorage, mockRefresher)

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cred, err := svc.GetValidTokens(context.Background(), fmt.Sprintf("session-%d", i%4), "entra")
			assert.NoError(t, err)
			assert.NotNil(t, cred)
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for concurrent reads")
	}
}

// Pins today's session-path parity; the owner check moves into the refresher
// with the user-keyed option.
func TestInProcessService_GetAllUpstreamCredentials_DoesNotCheckRefreshedRowOwner(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	row := &storage.UpstreamTokens{
		ProviderID:   "entra",
		AccessToken:  "expired-access-token",
		RefreshToken: "refresh-token",
		UserID:       "user-1",
		ExpiresAt:    time.Now().Add(-time.Hour),
	}
	refreshed := &storage.UpstreamTokens{
		ProviderID:  "entra",
		AccessToken: "new-access-token",
		UserID:      "user-2",
		ExpiresAt:   time.Now().Add(time.Hour),
	}
	mockStorage := storagemocks.NewMockUpstreamTokenStorage(ctrl)
	mockStorage.EXPECT().GetAllUpstreamTokens(gomock.Any(), "session-1").
		Return(map[string]*storage.UpstreamTokens{"entra": row}, nil)
	mockRefresher := storagemocks.NewMockUpstreamTokenRefresher(ctrl)
	mockRefresher.EXPECT().RefreshAndStore(gomock.Any(), "session-1", row).Return(refreshed, nil)

	creds, failed, err := NewInProcessService(mockStorage, mockRefresher).
		GetAllUpstreamCredentials(context.Background(), "session-1")

	require.NoError(t, err)
	assert.Empty(t, failed)
	assert.Equal(t, "new-access-token", creds["entra"].AccessToken)
}

// allowRowIDResolution lets the service resolve storage row IDs, which it does
// to key ID-token suppression. Each session and provider pair gets its own row,
// as with session-keyed storage.
func allowRowIDResolution(s *storagemocks.MockUpstreamTokenStorage) {
	s.EXPECT().ResolveUpstreamTokenRowID(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, sessionID, providerName string) (storage.UpstreamTokenRowID, error) {
			return storage.UpstreamTokenRowID(sessionID + "/" + providerName), nil
		})
}

// unwrappingStorage is a decorator above the user-keyed layer that exposes
// Unwrap, as an embedder's own decorator might.
type unwrappingStorage struct{ storage.Storage }

func (s unwrappingStorage) Unwrap() storage.Storage { return s.Storage }

// upstreamUnwrappingStorage is a decorator over the user-keyed layer's
// UpstreamTokenStorage view that exposes Unwrap() storage.UpstreamTokenStorage.
type upstreamUnwrappingStorage struct{ storage.UpstreamTokenStorage }

func (s upstreamUnwrappingStorage) Unwrap() storage.UpstreamTokenStorage {
	return s.UpstreamTokenStorage
}

func TestInProcessService_UserKeyed(t *testing.T) {
	t.Parallel()
	base := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = base.Close() })
	wrapper, err := storage.NewUserKeyedUpstreamStorage(base)
	require.NoError(t, err)

	tests := []struct {
		name string
		stor storage.UpstreamTokenStorage
		want bool
	}{
		{name: "the user-keyed layer", stor: wrapper, want: true},
		{name: "a decorator above the user-keyed layer", stor: unwrappingStorage{wrapper}, want: true},
		{name: "an UpstreamTokenStorage decorator above the user-keyed layer",
			stor: upstreamUnwrappingStorage{wrapper}, want: true},
		{name: "an UpstreamTokenStorage decorator above session-keyed storage",
			stor: upstreamUnwrappingStorage{base}, want: false},
		{name: "session-keyed storage", stor: base, want: false},
		{name: "a decorator above session-keyed storage", stor: unwrappingStorage{base}, want: false},
		{name: "no storage", stor: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, NewInProcessService(tt.stor, nil).UserKeyed())
		})
	}
}
