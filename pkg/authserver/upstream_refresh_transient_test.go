// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// TestUpstreamRefreshTransientFailure_KeepsRowAndRecovers drives the real
// provider, refresher and upstream token service while the IdP's token endpoint
// answers 503 once. The refresher must keep the stored row and its refresh
// token, and the next read must refresh and succeed once the IdP answers again.
func TestUpstreamRefreshTransientFailure_KeepsRowAndRecovers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var calls atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh",` +
			`"token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(idp.Close)

	provider, err := upstream.NewOAuth2Provider(&upstream.OAuth2Config{
		CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "client", RedirectURI: "http://localhost/callback"},
		AuthorizationEndpoint: idp.URL + "/authorize",
		TokenEndpoint:         idp.URL + "/token",
	})
	require.NoError(t, err)

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	require.NoError(t, stor.StoreUpstreamTokens(ctx, "session", "idp", &storage.UpstreamTokens{
		ProviderID:       "idp",
		AccessToken:      "expired-access",
		RefreshToken:     "upstream-refresh",
		ExpiresAt:        time.Now().Add(-time.Minute),
		SessionExpiresAt: time.Now().Add(time.Hour),
		UserID:           "user",
		UpstreamSubject:  "subject",
		ClientID:         testClientID,
	}))

	refresher := &upstreamTokenRefresher{
		providers:            map[string]upstream.OAuth2Provider{"idp": provider},
		storage:              stor,
		refreshTokenLifespan: time.Hour,
	}
	svc := upstreamtoken.NewInProcessService(stor, refresher)

	creds, failed, err := svc.GetAllUpstreamCredentials(ctx, "session")
	require.NoError(t, err)
	require.Empty(t, creds)
	require.Contains(t, failed, "idp")

	rows, err := stor.GetAllUpstreamTokens(ctx, "session")
	require.NoError(t, err)
	require.Contains(t, rows, "idp")
	require.Equal(t, "upstream-refresh", rows["idp"].RefreshToken, "a transient failure keeps the refresh token")

	creds, failed, err = svc.GetAllUpstreamCredentials(ctx, "session")
	require.NoError(t, err)
	require.Empty(t, failed)
	require.Equal(t, "new-access", creds["idp"].AccessToken)
	require.Equal(t, int32(2), calls.Load())
}
