// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authoauth2 "authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto/oautherr"
)

// TestUpstreamRefreshRejection_ReachesServiceCallers verifies that an IdP's
// invalid_grant answer to an upstream refresh survives the provider, the
// refresher and the upstream token service, so both GetValidTokens and
// GetAllUpstreamCredentials callers can tell it from a transient failure. The
// token endpoint's *oauth2.RetrieveError survives the same path, so the
// oautherr predicates classify every other answer too.
func TestUpstreamRefreshRejection_ReachesServiceCallers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		tokenEndpoint    http.HandlerFunc
		closeBeforeUse   bool
		wantInvalidGrant bool
		wantPermanent    bool
		// wantStatus is the token endpoint's HTTP status, or 0 when no
		// response arrived and no RetrieveError should be in the chain.
		wantStatus int
	}{
		{
			name: "invalid_grant is definitive",
			tokenEndpoint: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token revoked"}`))
			},
			wantInvalidGrant: true,
			wantPermanent:    true,
			wantStatus:       http.StatusBadRequest,
		},
		{
			name: "other 4xx error code is not invalid_grant",
			tokenEndpoint: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			},
			wantPermanent: true,
			wantStatus:    http.StatusUnauthorized,
		},
		{
			name: "5xx is transient",
			tokenEndpoint: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name: "429 is transient",
			tokenEndpoint: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name: "4xx without an OAuth error code is transient",
			tokenEndpoint: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<html>blocked by WAF</html>`))
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:           "network error is transient",
			tokenEndpoint:  func(http.ResponseWriter, *http.Request) {},
			closeBeforeUse: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			idp := httptest.NewServer(tt.tokenEndpoint)
			t.Cleanup(idp.Close)
			tokenURL := idp.URL + "/token"
			if tt.closeBeforeUse {
				// Reserve a loopback port nothing listens on so the dial fails.
				l, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				tokenURL = "http://" + l.Addr().String() + "/token"
				require.NoError(t, l.Close())
			}

			provider, err := upstream.NewOAuth2Provider(&upstream.OAuth2Config{
				CommonOAuthConfig: upstream.CommonOAuthConfig{
					ClientID:    "client",
					RedirectURI: "http://localhost/callback",
				},
				AuthorizationEndpoint: idp.URL + "/authorize",
				TokenEndpoint:         tokenURL,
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

			_, err = svc.GetValidTokens(ctx, "session", "idp")
			require.ErrorIs(t, err, upstreamtoken.ErrRefreshFailed)
			assert.Equal(t, tt.wantInvalidGrant, errors.Is(err, upstream.ErrGrantRejected), "GetValidTokens: %v", err)
			assert.Equal(t, tt.wantInvalidGrant, oautherr.IsRejectedRefreshGrant(err), "GetValidTokens: %v", err)
			assert.Equal(t, tt.wantPermanent, oautherr.IsPermanentCredentialError(err), "GetValidTokens: %v", err)
			assertRetrieveErrorInChain(t, err, tt.wantStatus)

			creds, failed, err := svc.GetAllUpstreamCredentials(ctx, "session")
			require.NoError(t, err)
			assert.Empty(t, creds)
			require.Contains(t, failed, "idp")
			require.ErrorIs(t, failed["idp"], upstreamtoken.ErrRefreshFailed)
			assert.Equal(t, tt.wantInvalidGrant, errors.Is(failed["idp"], upstream.ErrGrantRejected),
				"GetAllUpstreamCredentials: %v", failed["idp"])
			assert.Equal(t, tt.wantInvalidGrant, oautherr.IsRejectedRefreshGrant(failed["idp"]),
				"GetAllUpstreamCredentials: %v", failed["idp"])
			assert.Equal(t, tt.wantPermanent, oautherr.IsPermanentCredentialError(failed["idp"]),
				"GetAllUpstreamCredentials: %v", failed["idp"])
			// Each answer in this table is an OAuth verdict or a transient failure.
			assert.Equal(t, !tt.wantPermanent, upstreamtoken.IsTransientRefreshFailure(failed["idp"]),
				"IsTransientRefreshFailure: %v", failed["idp"])
			assertRetrieveErrorInChain(t, failed["idp"], tt.wantStatus)
		})
	}
}

// assertRetrieveErrorInChain checks that err carries the token endpoint's
// *oauth2.RetrieveError with wantStatus and no response body, or carries none
// when wantStatus is 0.
func assertRetrieveErrorInChain(t *testing.T, err error, wantStatus int) {
	t.Helper()
	got, ok := errors.AsType[*oauth2.RetrieveError](err)
	if wantStatus == 0 {
		assert.False(t, ok, "unexpected RetrieveError in chain: %v", err)
		return
	}
	require.True(t, ok, "RetrieveError not in chain: %v", err)
	require.NotNil(t, got.Response)
	assert.Equal(t, wantStatus, got.Response.StatusCode)
	assert.Nil(t, got.Response.Request)
	assert.Empty(t, got.Body)
}

// TestUpstreamRefreshRejection_GuardAudit drives a refresh grant whose
// upstream refresh token the IdP rejects through the real provider, refresher
// and user-keyed refresh guard, and pins the audit trail of the refusal: the
// rejected upstream refresh, and the guard's revocation of the grant.
func TestUpstreamRefreshRejection_GuardAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token revoked"}`))
	}))
	t.Cleanup(idp.Close)
	provider, err := upstream.NewOAuth2Provider(&upstream.OAuth2Config{
		CommonOAuthConfig:     upstream.CommonOAuthConfig{ClientID: "client", RedirectURI: "http://localhost/callback"},
		AuthorizationEndpoint: idp.URL + "/authorize",
		TokenEndpoint:         idp.URL + "/token",
	})
	require.NoError(t, err)

	base := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = base.Close() })
	stor, err := storage.NewUserKeyedUpstreamStorage(base)
	require.NoError(t, err)
	const upstreamRefreshToken = "upstream-refresh-token-value"
	require.NoError(t, stor.StoreUpstreamTokens(guardUserCtx(), guardTestTSID, "idp", &storage.UpstreamTokens{
		ProviderID:       "idp",
		AccessToken:      "expired-upstream-access-value",
		RefreshToken:     upstreamRefreshToken,
		ExpiresAt:        time.Now().Add(-time.Minute),
		SessionExpiresAt: time.Now().Add(time.Hour),
		UserID:           guardUserID,
		UpstreamSubject:  "subject",
		ClientID:         testClientID,
	}))

	auditor, log := newBufferedAuditAuditor(t)
	audited := upstreamAudit{auditor: auditor, issuer: testIssuer}
	refresher := newUpstreamTokenRefresher([]handlers.NamedUpstream{{Name: "idp", Provider: provider}}, stor, time.Hour)
	refresher.audit = audited
	guard, err := newUserKeyedUpstreamRefreshGuard(stor, refresher, []string{"idp"})
	require.NoError(t, err)
	guard.recheckDelay = 0
	guard.audit = audited

	grant := guardRequestFor(guardUserID, guardTestTSID)
	require.NoError(t, base.CreateRefreshTokenSession(ctx, "rt-sig", "at-sig", grant))
	require.NoError(t, base.CreateAccessTokenSession(ctx, "at-sig", grant))
	tokenRequest := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	tokenRequest.RemoteAddr = "192.0.2.7:4242"
	reqCtx := coreaudit.ContextWithRequestID(context.WithValue(ctx, authoauth2.RequestContextKey, tokenRequest), "guard-request")

	err = guard.HandleTokenEndpointRequest(reqCtx, grant)
	require.ErrorIs(t, err, authoauth2.ErrInvalidGrant)

	events := log.events(t)
	require.Len(t, events, 2, log.String())
	refresh, revoke := events[0], events[1]
	wantSubjects := map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
		coreaudit.SubjectKeyUserID:        guardUserID,
		coreaudit.SubjectKeyIssuer:        testIssuer,
		coreaudit.SubjectKeyClientID:      testClientID,
	}
	reason := func(event map[string]any) any {
		extra, _ := event["metadata"].(map[string]any)["extra"].(map[string]any)
		return extra[coreaudit.MetadataExtraKeyReason]
	}

	assert.Equal(t, audit.EventTypeAuthServerUpstreamTokenRefresh, refresh["type"])
	assert.Equal(t, audit.OutcomeFailure, refresh["outcome"])
	assert.Equal(t, "invalid_grant", reason(refresh))
	assert.Equal(t, wantSubjects, refresh["subjects"])
	assert.Equal(t, map[string]any{"type": "upstream_session", "id": "", "upstream_provider": "idp"},
		refresh["target"], "user-keyed rows belong to the user, not to a token session")

	assert.Equal(t, audit.EventTypeAuthServerGrantRevoke, revoke["type"])
	assert.Equal(t, audit.OutcomeSuccess, revoke["outcome"])
	assert.Equal(t, "upstream_refresh_rejected", reason(revoke))
	assert.Equal(t, wantSubjects, revoke["subjects"])
	assert.Equal(t, map[string]any{"type": "grant", "id": guardTestRequestID, "upstream_provider": "idp"},
		revoke["target"])
	source, _ := revoke["source"].(map[string]any)
	assert.Equal(t, "192.0.2.7", source["value"], "the revocation names the token request's connection")

	audittest.NewChecker(audittest.WithSecrets(upstreamRefreshToken, "expired-upstream-access-value")).
		AssertConforms(t, []byte(log.String()))
}
