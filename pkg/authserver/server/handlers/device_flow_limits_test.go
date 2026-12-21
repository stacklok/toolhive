// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// countingStorage counts the pending device logins a handler stores.
type countingStorage struct {
	storage.Storage
	pendingDeviceLogins atomic.Int32
}

func (s *countingStorage) StorePendingDeviceLogin(ctx context.Context, state string, pending *storage.PendingDeviceLogin) error {
	s.pendingDeviceLogins.Add(1)
	return s.Storage.StorePendingDeviceLogin(ctx, state, pending)
}

// countingDeviceStorage counts the device requests a handler stores.
type countingDeviceStorage struct {
	storage.DeviceCodeStorage
	deviceRequests atomic.Int32
}

func (s *countingDeviceStorage) StoreDeviceRequest(ctx context.Context, device *storage.DeviceRequest) error {
	s.deviceRequests.Add(1)
	return s.DeviceCodeStorage.StoreDeviceRequest(ctx, device)
}

func TestNewHandler_DeviceFlowLimiters(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)

	require.NotNil(t, h.deviceLoginLimiter)
	assert.Equal(t, DefaultAuthorizeRate, h.deviceLoginLimiter.Limit())
	assert.Equal(t, DefaultAuthorizeBurst, h.deviceLoginLimiter.Burst())
	require.NotNil(t, h.deviceAuthorizationLimiter)
	assert.Equal(t, rate.Limit(1), h.deviceAuthorizationLimiter.Limit())
	assert.Equal(t, 5, h.deviceAuthorizationLimiter.Burst())
}

func TestDeviceVerificationSubmitHandler_LimitsStoredLogins(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	counting := &countingStorage{Storage: h.storage}
	h.storage = counting
	// Two tokens and no refill, so the third stored login is refused.
	h.deviceLoginLimiter = rate.NewLimiter(0, 2)
	_, userCode := issueDeviceCode(t, h)

	// Rejected submissions store nothing and do not spend a token.
	for range 5 {
		rec := postDeviceUserCode(t, h, "ZZZZ-9999")
		require.Equal(t, http.StatusBadRequest, rec.Code)
	}
	rec := postDeviceForm(t, h, url.Values{"user_code": {userCode}})
	require.Equal(t, http.StatusBadRequest, rec.Code, "a submission without the form token is rejected first")

	// The same user code may be submitted again, for example from a second
	// browser tab; each submission stores its own pending login.
	_, firstState := submitDeviceUserCode(t, h, mockUpstream, userCode)
	_, secondState := submitDeviceUserCode(t, h, mockUpstream, userCode)
	assert.NotEqual(t, firstState, secondState)
	require.EqualValues(t, 2, counting.pendingDeviceLogins.Load())

	rec = postDeviceUserCode(t, h, userCode)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Empty(t, rec.Header().Get("Location"), "no upstream redirect when the login is not stored")
	assert.Contains(t, rec.Body.String(), "Too many sign-in attempts")
	assert.EqualValues(t, 2, counting.pendingDeviceLogins.Load(), "a refused submission must not store a pending login")
	assert.Equal(t, secondState, mockUpstream.capturedState, "no upstream authorization URL is built for a refused submission")
}

func TestDeviceAuthorizationHandler_InvalidRequestsDoNotSpendTokens(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)
	counting := &countingDeviceStorage{DeviceCodeStorage: h.deviceStorage}
	h.deviceStorage = counting
	h.deviceAuthorizationLimiter = rate.NewLimiter(0, 2)
	routes := chi.NewRouter()
	h.OAuthRoutes(routes)

	post := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/device_authorization", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		return rec
	}

	// None of these get as far as storing a device request.
	invalid := []url.Values{
		{},
		{"client_id": {"no-such-client"}},
		{"client_id": {"device-client"}, "scope": {"not-supported"}},
	}
	for range 5 {
		for _, form := range invalid {
			rec := post(form)
			require.NotEqual(t, http.StatusOK, rec.Code)
			require.NotEqual(t, http.StatusTooManyRequests, rec.Code)
		}
	}
	require.Zero(t, counting.deviceRequests.Load())

	valid := url.Values{"client_id": {"device-client"}, "scope": {"openid"}}
	require.Equal(t, http.StatusOK, post(valid).Code)
	require.Equal(t, http.StatusOK, post(valid).Code)
	require.EqualValues(t, 2, counting.deviceRequests.Load())
	rec := post(valid)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.EqualValues(t, 2, counting.deviceRequests.Load(), "a refused request must not store a device request")

	// With the bucket empty, the endpoint refuses before it authenticates the
	// client, so an unknown client gets the same 429 rather than invalid_client.
	rec = post(url.Values{"client_id": {"no-such-client"}})
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
}
