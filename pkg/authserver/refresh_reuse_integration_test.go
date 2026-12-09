// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// rotationWindowPause is longer than the storage backends' recent-rotation
// window. The window is unexported, so the tests use a margin.
const rotationWindowPause = 6 * time.Second

// pastRotationWindow waits out the recent-rotation window. Both backends
// measure it from the wall clock, so FastForward on miniredis does not move it.
// maxInsideWindowElapsed is how long after rotation a replay may arrive and
// still be asserted to fall inside the rotation window.
const maxInsideWindowElapsed = 4 * time.Second

func pastRotationWindow(t *testing.T) {
	t.Helper()
	time.Sleep(rotationWindowPause)
}

// issueRefreshToken runs the authorization code flow and returns the refresh
// token of the resulting grant.
func issueRefreshToken(t *testing.T, ts *testServer) string {
	t.Helper()

	verifier := servercrypto.GeneratePKCEVerifier()
	authCode, _ := completeAuthorizationFlow(t, ts.Server.URL, authorizationParams{
		ClientID:     testClientID,
		RedirectURI:  testRedirectURI,
		State:        "refresh-reuse-state",
		Challenge:    servercrypto.ComputePKCEChallenge(verifier),
		Scope:        "openid profile offline_access",
		ResponseType: "code",
	})
	resp := makeTokenRequest(t, ts.Server.URL, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"client_id":     {testClientID},
		"redirect_uri":  {testRedirectURI},
		"code_verifier": {verifier},
	})
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	refreshToken, _ := parseTokenResponse(t, resp)["refresh_token"].(string)
	require.NotEmpty(t, refreshToken)
	return refreshToken
}

// refreshWith presents a refresh token and returns the status, the new
// refresh token (empty on failure), the error code and the error description.
func refreshWith(t *testing.T, ts *testServer, refreshToken string) (int, string, string, string) {
	t.Helper()

	resp := makeTokenRequest(t, ts.Server.URL, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {testClientID},
	})
	defer resp.Body.Close()
	body := parseTokenResponse(t, resp)
	next, _ := body["refresh_token"].(string)
	code, _ := body["error"].(string)
	desc, _ := body["error_description"].(string)
	return resp.StatusCode, next, code, desc
}

// tryRefresh presents a refresh token without touching testing.T, so it can
// run on goroutines other than the test's.
func tryRefresh(ts *testServer, refreshToken string) (int, map[string]any, error) {
	params := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {testClientID},
	}
	req, err := http.NewRequest(http.MethodPost, ts.Server.URL+"/oauth/token", strings.NewReader(params.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func refreshReuseBackends() []struct {
	name string
	opts []testServerOption
} {
	return []struct {
		name string
		opts []testServerOption
	}{
		{name: "memory"},
		{name: "redis", opts: []testServerOption{withRedisBackedStorage()}},
	}
}

// TestIntegration_RefreshToken_ReuseRevokesGrant checks that presenting a
// rotated refresh token after the concurrency window revokes the whole grant.
// It makes no assertion about the inside of the window, so a slow runner cannot
// skip it.
func TestIntegration_RefreshToken_ReuseRevokesGrant(t *testing.T) {
	t.Parallel()

	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			m := startMockOIDC(t)
			ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer

			first := issueRefreshToken(t, ts)
			status, second, _, _ := refreshWith(t, ts, first)
			require.Equal(t, http.StatusOK, status)
			status, third, _, _ := refreshWith(t, ts, second)
			require.Equal(t, http.StatusOK, status)
			require.NotEmpty(t, third)

			pastRotationWindow(t)

			status, _, code, desc := refreshWith(t, ts, first)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_grant", code)
			assert.Contains(t, desc, "already used")

			// second was rotated into third, so only third shows the revocation.
			status, _, code, desc = refreshWith(t, ts, third)
			assert.Equal(t, http.StatusBadRequest, status, "the live refresh token must be revoked")
			assert.Equal(t, "invalid_grant", code)
			assert.Contains(t, desc, "malformed or not valid")
		})
	}
}

// TestIntegration_RefreshToken_ReplayInsideWindow checks that presenting a
// rotated refresh token inside the concurrency window is refused without
// revoking the grant.
func TestIntegration_RefreshToken_ReplayInsideWindow(t *testing.T) {
	t.Parallel()

	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			m := startMockOIDC(t)
			ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer

			first := issueRefreshToken(t, ts)
			rotatedAt := time.Now()
			status, second, _, _ := refreshWith(t, ts, first)
			require.Equal(t, http.StatusOK, status)
			require.NotEmpty(t, second)

			status, _, code, desc := refreshWith(t, ts, first)
			if elapsed := time.Since(rotatedAt); elapsed > maxInsideWindowElapsed {
				// A slow runner can push the replay past the real-time window, where
				// it correctly revokes the grant. The storage tests cover the window
				// with a manual clock, and the after-window behaviour has its own test.
				t.Skipf("replay arrived %s after rotation, too close to the window to assert on it", elapsed)
			}
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_grant", code)
			assert.Contains(t, desc, "malformed or not valid")

			status, third, _, _ := refreshWith(t, ts, second)
			require.Equal(t, http.StatusOK, status, "the successor must still work inside the window")
			require.NotEmpty(t, third)
		})
	}
}

// TestIntegration_RefreshToken_ConcurrentRedemption checks that of many
// simultaneous refreshes with one token exactly one succeeds, the others get a
// retryable or invalid_grant error, and the winner's successor still works.
//
// The test does not require an invalid_request among the losers. A loser gets
// invalid_request only if it read the live token before the winner rotated it;
// one that arrives after gets invalid_grant. Which one happens depends on
// request scheduling: in 150 runs, the in-memory backend produced no
// invalid_request in about a third of them, and Redis always produced some.
// Both outcomes are correct, and the storage tests cover the single-winner
// rotation and its ErrSerializationFailure directly.
func TestIntegration_RefreshToken_ConcurrentRedemption(t *testing.T) {
	t.Parallel()

	const racers = 16
	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			m := startMockOIDC(t)
			ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer
			token := issueRefreshToken(t, ts)

			type result struct {
				status int
				body   map[string]any
				err    error
			}
			results := make([]result, racers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range racers {
				wg.Go(func() {
					<-start
					status, body, err := tryRefresh(ts, token)
					results[i] = result{status, body, err}
				})
			}
			close(start)
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				require.FailNow(t, "concurrent refresh requests did not finish")
			}

			var winners []string
			for _, r := range results {
				require.NoError(t, r.err)
				if r.status == http.StatusOK {
					next, _ := r.body["refresh_token"].(string)
					winners = append(winners, next)
					continue
				}
				code, _ := r.body["error"].(string)
				assert.Equal(t, http.StatusBadRequest, r.status)
				assert.Contains(t, []string{"invalid_request", "invalid_grant"}, code)
			}
			require.Len(t, winners, 1, "exactly one concurrent refresh may succeed")
			require.NotEmpty(t, winners[0])

			status, _, _, _ := refreshWith(t, ts, winners[0])
			assert.Equal(t, http.StatusOK, status, "the winner's successor must survive the losers")
		})
	}
}

// TestIntegration_RefreshToken_SuccessorAfterRevocationIsRefused simulates the
// gap in which a successor refresh token is stored after reuse revocation has
// already run: the live row of the winner's token is captured, reuse revokes
// the grant, and the row is put back. Using it must be refused and must revoke
// the grant again.
func TestIntegration_RefreshToken_SuccessorAfterRevocationIsRefused(t *testing.T) {
	t.Parallel()

	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			m := startMockOIDC(t)
			ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer
			stor, ok := ts.storage.(storage.Storage)
			require.True(t, ok, "test server storage must implement storage.Storage")
			ctx := t.Context()

			first := issueRefreshToken(t, ts)
			status, second, _, _ := refreshWith(t, ts, first)
			require.Equal(t, http.StatusOK, status)

			// The signature of a fosite HMAC token is the part after the dot.
			_, secondSig, found := strings.Cut(second, ".")
			require.True(t, found)
			secondRow, err := stor.GetRefreshTokenSession(ctx, secondSig, nil)
			require.NoError(t, err)

			pastRotationWindow(t)
			status, _, code, desc := refreshWith(t, ts, first)
			require.Equal(t, http.StatusBadRequest, status)
			require.Equal(t, "invalid_grant", code)
			require.Contains(t, desc, "already used")
			_, err = stor.GetRefreshTokenSession(ctx, secondSig, nil)
			require.Error(t, err, "revocation must have removed the live token")

			require.NoError(t, stor.CreateRefreshTokenSession(ctx, secondSig, "", secondRow))

			status, next, code, desc := refreshWith(t, ts, second)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_grant", code)
			assert.Contains(t, desc, "already used")
			assert.Empty(t, next)

			_, err = stor.GetRefreshTokenSession(ctx, secondSig, nil)
			require.Error(t, err, "the refused successor's row must be gone")
			assert.ErrorIs(t, err, storage.ErrNotFound)
		})
	}
}

// TestIntegration_RefreshToken_LoserRetryAfterWindowRevokesGrant pins the
// documented behaviour for a race loser: the winner has already committed, so
// retrying with the same token after the window is reuse. It revokes the grant,
// including the winner's new token.
func TestIntegration_RefreshToken_LoserRetryAfterWindowRevokesGrant(t *testing.T) {
	t.Parallel()

	const racers = 4
	for _, backend := range refreshReuseBackends() {
		t.Run(backend.name, func(t *testing.T) {
			t.Parallel()

			m := startMockOIDC(t)
			ts := setupTestServerWithMockOIDC(t, m, backend.opts...).testServer
			token := issueRefreshToken(t, ts)

			statuses := make([]int, racers)
			bodies := make([]map[string]any, racers)
			errs := make([]error, racers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range racers {
				wg.Go(func() {
					<-start
					statuses[i], bodies[i], errs[i] = tryRefresh(ts, token)
				})
			}
			close(start)
			wg.Wait()

			var winnerToken string
			var losers int
			for i := range racers {
				require.NoError(t, errs[i])
				if statuses[i] == http.StatusOK {
					winnerToken, _ = bodies[i]["refresh_token"].(string)
					continue
				}
				losers++
			}
			require.NotEmpty(t, winnerToken, "exactly one racer must win")
			require.Equal(t, racers-1, losers)

			pastRotationWindow(t)

			status, _, code, desc := refreshWith(t, ts, token)
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, "invalid_grant", code)
			assert.Contains(t, desc, "already used")

			status, _, code, _ = refreshWith(t, ts, winnerToken)
			assert.Equal(t, http.StatusBadRequest, status, "the winner's token must be revoked too")
			assert.Equal(t, "invalid_grant", code)
		})
	}
}
