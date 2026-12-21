// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	serveridentity "github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// setupDeviceVerificationHandler builds a Handler with device flow enabled,
// one mock upstream, and a registered public device_code client. Returns the
// handler and the mock upstream so tests can configure/inspect the exchange.
func setupDeviceVerificationHandler(t *testing.T) (*Handler, *mockIDPProvider) {
	t.Helper()

	stor := storage.NewMemoryStorage()
	ctx := context.Background()

	client := &oauth2.DefaultClient{
		ID:         "device-client",
		GrantTypes: []string{oauthproto.GrantTypeDeviceCode},
		Scopes:     []string{"openid"},
		Public:     true,
	}
	require.NoError(t, stor.RegisterClient(ctx, client))

	mockUpstream := &mockIDPProvider{
		providerType:     upstream.ProviderTypeOAuth2,
		authorizationURL: "https://idp.example.com/authorize",
		exchangeResult: &upstream.Identity{
			Tokens: &upstream.Tokens{
				AccessToken: "upstream-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
			},
			Subject: "upstream-subject-1",
			Name:    "Ada Lovelace",
			Email:   "ada@example.com",
		},
	}

	fositeConfig := &oauth2.Config{}
	provider := oauth2.New(stor, fositeConfig)
	config := &server.AuthorizationServerConfig{
		Config:            fositeConfig,
		ScopesSupported:   []string{"openid"},
		DeviceFlowEnabled: true,
	}
	h, err := NewHandler(provider, config, stor, []NamedUpstream{{Name: "test-upstream", Provider: mockUpstream}})
	require.NoError(t, err)

	return h, mockUpstream
}

// issueDeviceCode drives POST /oauth/device_authorization for the
// "device-client" client registered by setupDeviceVerificationHandler (and
// the equivalent client every test in this file registers directly) and
// returns the device_code/user_code pair. With an auditor attached it writes
// an auth_server.device_authorization.request event, so a test that asserts
// on the events of a later step attaches its auditor after this call.
func issueDeviceCode(t *testing.T, h *Handler) (deviceCode, userCode string) {
	t.Helper()

	form := url.Values{"client_id": {"device-client"}, "scope": {"openid"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/device_authorization", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
	rec := httptest.NewRecorder()

	h.DeviceAuthorizationHandler(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return body["device_code"].(string), body["user_code"].(string)
}

var confirmTokenPattern = regexp.MustCompile(`name="confirm_token" value="([^"]+)"`)

func extractConfirmToken(t *testing.T, body string) string {
	t.Helper()
	matches := confirmTokenPattern.FindStringSubmatch(body)
	require.Len(t, matches, 2, "confirm_token not found in body: %s", body)
	return matches[1]
}

func TestDeviceVerificationHandler_RendersForm(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/oauth/device?user_code=abcd-1234", nil)
	rec := httptest.NewRecorder()

	h.DeviceVerificationHandler(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `value="ABCD-1234"`)

	// The form carries the anti-forgery token that its cookie must echo.
	cookie, token := deviceFormCredentials(t, rec)
	assert.Equal(t, cookie.Value, token)
	assert.True(t, cookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
}

func TestDeviceVerificationFlow_ApproveHappyPath(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	deviceCode, userCode := issueDeviceCode(t, h)

	// Step 1: submit the user_code.
	submitRec := postDeviceUserCode(t, h, userCode)

	require.Equal(t, http.StatusFound, submitRec.Code, "body: %s", submitRec.Body.String())
	state := mockUpstream.capturedState
	require.NotEmpty(t, state)

	// Step 2: upstream redirects back to the shared /oauth/callback endpoint.
	callbackReq := newCallbackRequest("code=upstream-code&state="+state, bindingCookieFrom(t, submitRec, state))
	callbackRec := httptest.NewRecorder()
	h.CallbackHandler(callbackRec, callbackReq)

	require.Equal(t, http.StatusOK, callbackRec.Code, "body: %s", callbackRec.Body.String())
	assert.Contains(t, callbackRec.Body.String(), "Ada Lovelace")
	confirmToken := extractConfirmToken(t, callbackRec.Body.String())

	// Step 3: approve.
	confirmForm := url.Values{"confirm_token": {confirmToken}, "action": {"approve"}}
	confirmReq := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(confirmForm.Encode()))
	confirmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmRec := httptest.NewRecorder()
	h.DeviceVerificationConfirmHandler(confirmRec, confirmReq)

	require.Equal(t, http.StatusOK, confirmRec.Code, "body: %s", confirmRec.Body.String())
	assert.Contains(t, confirmRec.Body.String(), "Device authorized")

	device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusAuthorized, device.Status)
	assert.NotEmpty(t, device.ResolvedUserID)
	assert.Equal(t, "Ada Lovelace", device.ResolvedUserName)
	assert.Equal(t, "ada@example.com", device.ResolvedUserEmail)
	require.NotEmpty(t, device.SessionID)

	// The upstream tokens exchanged during login must be retrievable under
	// the device grant's final session id -- otherwise any downstream
	// consumer that looks up upstream tokens by session id (token
	// injection, refresh) finds nothing for this session.
	tokens, err := h.storage.GetUpstreamTokens(context.Background(), device.SessionID, "test-upstream")
	require.NoError(t, err)
	assert.Equal(t, "upstream-access-token", tokens.AccessToken)
	assert.Equal(t, device.ResolvedUserID, tokens.UserID)
	assert.Equal(t, "device-client", tokens.ClientID)

	// The confirm_token is single-use.
	replayRec := httptest.NewRecorder()
	h.DeviceVerificationConfirmHandler(replayRec, confirmReq)
	assert.Equal(t, http.StatusBadRequest, replayRec.Code)
}

func TestDeviceVerificationFlow_Deny(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	deviceCode, userCode := issueDeviceCode(t, h)

	submitRec := postDeviceUserCode(t, h, userCode)
	require.Equal(t, http.StatusFound, submitRec.Code)

	callbackReq := newCallbackRequest("code=upstream-code&state="+mockUpstream.capturedState,
		bindingCookieFrom(t, submitRec, mockUpstream.capturedState))
	callbackRec := httptest.NewRecorder()
	h.CallbackHandler(callbackRec, callbackReq)
	require.Equal(t, http.StatusOK, callbackRec.Code)
	confirmToken := extractConfirmToken(t, callbackRec.Body.String())

	confirmForm := url.Values{"confirm_token": {confirmToken}, "action": {"deny"}}
	confirmReq := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(confirmForm.Encode()))
	confirmReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmRec := httptest.NewRecorder()
	h.DeviceVerificationConfirmHandler(confirmRec, confirmReq)

	require.Equal(t, http.StatusOK, confirmRec.Code)
	assert.Contains(t, confirmRec.Body.String(), "Access denied")

	device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusDenied, device.Status)

	// The confirm_token is single-use: replaying it (even with a different
	// action) must not flip the already-recorded decision.
	replayRec := httptest.NewRecorder()
	h.DeviceVerificationConfirmHandler(replayRec, confirmReq)
	assert.Equal(t, http.StatusBadRequest, replayRec.Code)

	device, err = h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusDenied, device.Status)
}

func TestDeviceVerificationSubmitHandler_InvalidUserCode(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)

	rec := postDeviceUserCode(t, h, "ZZZZ-9999")

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid or has expired")
}

// TestDeviceVerificationSubmitHandler_RequiresExactlyOneUpstream asserts that
// a multi-upstream deployment fails loudly at submit time rather than
// silently authenticating against whichever upstream happens to be
// configured first -- device flow has no client_id/redirect_uri of its own
// to route per-client the way AuthorizeHandler does.
func TestDeviceVerificationSubmitHandler_RequiresExactlyOneUpstream(t *testing.T) {
	t.Parallel()

	stor := storage.NewMemoryStorage()
	ctx := context.Background()
	client := &oauth2.DefaultClient{
		ID:         "device-client",
		GrantTypes: []string{oauthproto.GrantTypeDeviceCode},
		Scopes:     []string{"openid"},
		Public:     true,
	}
	require.NoError(t, stor.RegisterClient(ctx, client))

	fositeConfig := &oauth2.Config{}
	provider := oauth2.New(stor, fositeConfig)
	config := &server.AuthorizationServerConfig{
		Config:            fositeConfig,
		ScopesSupported:   []string{"openid"},
		DeviceFlowEnabled: true,
	}
	upstreams := []NamedUpstream{
		{Name: "upstream-a", Provider: &mockIDPProvider{authorizationURL: "https://a.example.com/authorize"}},
		{Name: "upstream-b", Provider: &mockIDPProvider{authorizationURL: "https://b.example.com/authorize"}},
	}
	h, err := NewHandler(provider, config, stor, upstreams)
	require.NoError(t, err)

	_, userCode := issueDeviceCode(t, h)

	rec := postDeviceUserCode(t, h, userCode)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "not configured for device-flow sign-in")
}

func TestCallbackHandler_UnknownStateForDeviceLogin(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=x&state=unknown-state", nil)
	rec := httptest.NewRecorder()

	h.CallbackHandler(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestCallbackHandler_UpstreamErrorForDeviceLogin covers the upstream IDP
// itself erroring (e.g. the human clicked "Deny" at the upstream login
// screen) mid device-flow login, before /oauth/callback ever receives a
// code. Without a device-flow branch in handleUpstreamError, this fell
// through to a generic 502 with the DeviceRequest left Pending -- the
// polling client would see authorization_pending until the device_code
// itself expired, instead of the denial surfacing immediately.
func TestCallbackHandler_UpstreamErrorForDeviceLogin(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	deviceCode, userCode := issueDeviceCode(t, h)

	submitRec := postDeviceUserCode(t, h, userCode)
	require.Equal(t, http.StatusFound, submitRec.Code)
	state := mockUpstream.capturedState
	require.NotEmpty(t, state)

	req := newCallbackRequest("error=access_denied&error_description=user+denied&state="+state,
		bindingCookieFrom(t, submitRec, state))
	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "Sign-in failed")

	device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusDenied, device.Status)

	// The pending device login is single-use: it must not still satisfy a
	// legitimate callback after being consumed by the error path above.
	replayReq := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=upstream-code&state="+state, nil)
	replayRec := httptest.NewRecorder()
	h.CallbackHandler(replayRec, replayReq)
	assert.Equal(t, http.StatusBadRequest, replayRec.Code)
}

func TestDeviceVerificationConfirmHandler_UnknownToken(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)

	form := url.Values{"confirm_token": {"unknown-token"}, "action": {"approve"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	h.DeviceVerificationConfirmHandler(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// A pending confirmation without upstream tokens is corrupt data, not a removed
// client. Approve must answer 500 before any client lookup, and deny must still
// record the denial because it runs first.
func TestDeviceVerificationConfirmHandler_MissingUpstreamTokens(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		action           string
		wantStatus       int
		wantBody         string
		wantDeviceStatus storage.DeviceRequestStatus
	}{
		{"approve", "approve", http.StatusInternalServerError, "Something went wrong", storage.DeviceRequestStatusPending},
		{"deny", "deny", http.StatusOK, "Access denied", storage.DeviceRequestStatusDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, mockUpstream := setupDeviceVerificationHandler(t)
			deviceCode, userCode := issueDeviceCode(t, h)

			submitRec, state := submitDeviceUserCode(t, h, mockUpstream, userCode)
			callbackRec := httptest.NewRecorder()
			h.CallbackHandler(callbackRec, newCallbackRequest("code=upstream-code&state="+state,
				bindingCookieFrom(t, submitRec, state)))
			require.Equal(t, http.StatusOK, callbackRec.Code, callbackRec.Body.String())
			confirmToken := extractConfirmToken(t, callbackRec.Body.String())

			// Replace the stored confirmation with one that has no upstream tokens.
			ctx := context.Background()
			pending, err := h.storage.LoadPendingDeviceConfirmation(ctx, confirmToken)
			require.NoError(t, err)
			require.NotNil(t, pending.UpstreamTokens)
			pending.UpstreamTokens = nil
			require.NoError(t, h.storage.StorePendingDeviceConfirmation(ctx, confirmToken, pending))

			form := url.Values{"confirm_token": {confirmToken}, "action": {tt.action}}
			req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h.DeviceVerificationConfirmHandler(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code, rec.Body.String())
			assert.Empty(t, rec.Header().Get("Location"))
			assert.Contains(t, rec.Body.String(), tt.wantBody)
			assert.NotContains(t, rec.Body.String(), "Device authorized")
			assert.NotContains(t, rec.Body.String(), "no longer valid")

			device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(ctx, deviceCode)
			require.NoError(t, err)
			assert.Equal(t, tt.wantDeviceStatus, device.Status)
		})
	}
}

// TestDeviceVerificationConfirmHandler_ConcurrentReplay drives two goroutines
// that submit the same confirm_token simultaneously. LoadPendingDeviceConfirmation
// and DeletePendingDeviceConfirmation are two independent storage operations
// (not an atomic get-and-delete), so this proves the confirm_token is
// single-use even under a race, backstopped by MarkDeviceRequestAuthorized/
// MarkDeviceRequestDenied's ErrInvalidState guard on the underlying device
// request's state machine.
func TestDeviceVerificationConfirmHandler_ConcurrentReplay(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	deviceCode, userCode := issueDeviceCode(t, h)

	submitRec := postDeviceUserCode(t, h, userCode)
	require.Equal(t, http.StatusFound, submitRec.Code)

	callbackReq := newCallbackRequest("code=upstream-code&state="+mockUpstream.capturedState,
		bindingCookieFrom(t, submitRec, mockUpstream.capturedState))
	callbackRec := httptest.NewRecorder()
	h.CallbackHandler(callbackRec, callbackReq)
	require.Equal(t, http.StatusOK, callbackRec.Code)
	confirmToken := extractConfirmToken(t, callbackRec.Body.String())

	const attempts = 10
	codes := make([]int, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			form := url.Values{"confirm_token": {confirmToken}, "action": {"approve"}}
			req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h.DeviceVerificationConfirmHandler(rec, req)
			codes[i] = rec.Code
		}(i)
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for concurrent confirm requests")
	}

	successes := 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			successes++
		case http.StatusBadRequest:
			// Expected: token already consumed by the winning request.
		default:
			t.Errorf("unexpected status code %d", code)
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent confirm attempt must succeed")

	device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusAuthorized, device.Status)
}

func TestNormalizeUserCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"already formatted", "ABCD-1234", "ABCD-1234"},
		{"lowercase", "abcd-1234", "ABCD-1234"},
		{"no dash", "ABCD1234", "ABCD-1234"},
		{"extra whitespace", "  ABCD-1234  ", "ABCD-1234"},
		{"wrong length left as-is", "ABC", "ABC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, normalizeUserCode(tt.in))
		})
	}
}

// submitDeviceUserCode drives POST /oauth/device for userCode and returns the
// recorder (whose redirect carries the browser-binding cookie) and the state
// threaded to the upstream.
func submitDeviceUserCode(t *testing.T, h *Handler, mockUpstream *mockIDPProvider, userCode string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec := postDeviceUserCode(t, h, userCode)
	require.Equal(t, http.StatusFound, rec.Code, "body: %s", rec.Body.String())
	require.NotEmpty(t, mockUpstream.capturedState)
	return rec, mockUpstream.capturedState
}

var formTokenPattern = regexp.MustCompile(`name="form_token" value="([^"]+)"`)

// deviceFormCredentials returns the anti-forgery cookie and hidden token that
// a rendered verification form carries.
func deviceFormCredentials(t *testing.T, rec *httptest.ResponseRecorder) (*http.Cookie, string) {
	t.Helper()
	matches := formTokenPattern.FindStringSubmatch(rec.Body.String())
	require.Len(t, matches, 2, "form_token not found in body: %s", rec.Body.String())
	name := deviceFormCookieName(testBindingSecure())
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c, matches[1]
		}
	}
	require.Failf(t, "device form cookie not set", "no cookie named %s in response", name)
	return nil, ""
}

// loadDeviceForm drives GET /oauth/device and returns the form's anti-forgery
// cookie and token.
func loadDeviceForm(t *testing.T, h *Handler) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.DeviceVerificationHandler(rec, httptest.NewRequest(http.MethodGet, "/oauth/device", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	return deviceFormCredentials(t, rec)
}

// postDeviceForm submits the verification form with the given fields and
// cookies and returns the recorder.
func postDeviceForm(t *testing.T, h *Handler, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.DeviceVerificationSubmitHandler(rec, req)
	return rec
}

// postDeviceUserCode loads the verification form and submits userCode through
// it, as a browser would, so the anti-forgery check passes.
func postDeviceUserCode(t *testing.T, h *Handler, userCode string) *httptest.ResponseRecorder {
	t.Helper()
	cookie, token := loadDeviceForm(t, h)
	return postDeviceForm(t, h, url.Values{"user_code": {userCode}, deviceFormTokenField: {token}}, cookie)
}

// TestDeviceVerificationSubmitHandler_RequiresFormToken proves the
// verification form cannot be submitted cross-site: a POST that does not echo
// the cookie this server set when it rendered the form is re-rendered with an
// error, no upstream redirect is issued, and no pending login is minted.
func TestDeviceVerificationSubmitHandler_RequiresFormToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// submit builds the forged request from a freshly loaded form.
		submit func(t *testing.T, h *Handler, userCode string, cookie *http.Cookie, token string) *httptest.ResponseRecorder
	}{
		{
			name: "no token and no cookie",
			submit: func(t *testing.T, h *Handler, userCode string, _ *http.Cookie, _ string) *httptest.ResponseRecorder {
				t.Helper()
				return postDeviceForm(t, h, url.Values{"user_code": {userCode}})
			},
		},
		{
			name: "token without the cookie (cross-site POST)",
			submit: func(t *testing.T, h *Handler, userCode string, _ *http.Cookie, token string) *httptest.ResponseRecorder {
				t.Helper()
				return postDeviceForm(t, h, url.Values{"user_code": {userCode}, deviceFormTokenField: {token}})
			},
		},
		{
			name: "cookie without the token",
			submit: func(t *testing.T, h *Handler, userCode string, cookie *http.Cookie, _ string) *httptest.ResponseRecorder {
				t.Helper()
				return postDeviceForm(t, h, url.Values{"user_code": {userCode}}, cookie)
			},
		},
		{
			name: "token from another form render",
			submit: func(t *testing.T, h *Handler, userCode string, cookie *http.Cookie, _ string) *httptest.ResponseRecorder {
				t.Helper()
				_, otherToken := loadDeviceForm(t, h)
				return postDeviceForm(t, h, url.Values{"user_code": {userCode}, deviceFormTokenField: {otherToken}}, cookie)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, mockUpstream := setupDeviceVerificationHandler(t)
			_, userCode := issueDeviceCode(t, h)
			cookie, token := loadDeviceForm(t, h)

			rec := tt.submit(t, h, userCode, cookie, token)

			assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
			assert.Contains(t, rec.Body.String(), "form has expired")
			assert.Empty(t, rec.Header().Get("Location"), "no redirect to the upstream")
			assert.Empty(t, mockUpstream.capturedState, "no pending device login minted")
			// The re-rendered form is submittable again.
			_, retryToken := deviceFormCredentials(t, rec)
			assert.NotEmpty(t, retryToken)
		})
	}
}

// TestDeviceVerificationFlow_CallbackRequiresBrowserBinding proves the
// device-flow login is bound to the browser that submitted the user_code:
// a callback from another browser gets 400, the device request is left
// pending rather than authorized or denied, and the consumed login cannot be
// completed afterwards even with the right cookie.
func TestDeviceVerificationFlow_CallbackRequiresBrowserBinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		query string
	}{
		{name: "upstream code without the cookie", query: "code=upstream-code&state="},
		{name: "upstream error without the cookie", query: "error=access_denied&state="},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, mockUpstream := setupDeviceVerificationHandler(t)
			deviceCode, userCode := issueDeviceCode(t, h)
			submitRec, state := submitDeviceUserCode(t, h, mockUpstream, userCode)
			cookie := bindingCookieFrom(t, submitRec, state)

			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, newCallbackRequest(tt.query+state))

			assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
			assert.Contains(t, rec.Body.String(), "browser that started it")
			assert.Empty(t, mockUpstream.capturedCode, "the upstream code must not be exchanged")

			device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
			require.NoError(t, err)
			assert.Equal(t, storage.DeviceRequestStatusPending, device.Status,
				"a foreign browser may neither authorize nor deny the device")

			// The login was consumed: the real browser cannot finish it either and
			// must resubmit the user_code.
			retryRec := httptest.NewRecorder()
			h.CallbackHandler(retryRec, newCallbackRequest("code=upstream-code&state="+state, cookie))
			assert.Equal(t, http.StatusBadRequest, retryRec.Code)
		})
	}
}

// TestDeviceVerificationForm_OutstandingFormsCoexist proves that opening the
// verification form twice (two tabs, or two servers sharing a cookie jar) does
// not invalidate the first form: the anti-forgery cookie is reused rather than
// rotated, and an error re-render keeps it as well.
func TestDeviceVerificationForm_OutstandingFormsCoexist(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)
	_, userCode := issueDeviceCode(t, h)

	cookieA, tokenA := loadDeviceForm(t, h)

	// Tab B loads the form while holding tab A's cookie: same token, no rotation.
	recB := httptest.NewRecorder()
	reqB := httptest.NewRequest(http.MethodGet, "/oauth/device", nil)
	reqB.AddCookie(cookieA)
	h.DeviceVerificationHandler(recB, reqB)
	cookieB, tokenB := deviceFormCredentials(t, recB)
	assert.Equal(t, tokenA, tokenB, "an outstanding form's token is reused")
	assert.Equal(t, cookieA.Value, cookieB.Value)

	// An error re-render (bad code) keeps the token too, so the other tab still works.
	recErr := postDeviceForm(t, h, url.Values{"user_code": {"ZZZZ-9999"}, deviceFormTokenField: {tokenA}}, cookieA)
	require.Equal(t, http.StatusBadRequest, recErr.Code)
	_, tokenAfterErr := deviceFormCredentials(t, recErr)
	assert.Equal(t, tokenA, tokenAfterErr)

	// Tab A submits with its original token and the (unchanged) cookie.
	rec := postDeviceForm(t, h, url.Values{"user_code": {userCode}, deviceFormTokenField: {tokenA}}, cookieA)
	assert.Equal(t, http.StatusFound, rec.Code, "body: %s", rec.Body.String())
}

// clientGoneStorage fails every client lookup with err, as client admission
// does (ErrNotFound) for a client removed from configuration.
type clientGoneStorage struct {
	storage.Storage
	err error
}

func (c clientGoneStorage) GetClient(context.Context, string) (oauth2.Client, error) {
	return nil, c.err
}

// A device request whose client no longer resolves must stop at each step of
// the verification page: no upstream redirect or code exchange, no
// confirmation page and no authorized device request.
func TestDeviceVerification_ClientNoLongerServed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		step       string
		err        error
		wantStatus int
	}{
		{"submit", "submit", storage.ErrNotFound, http.StatusBadRequest},
		{"completion", "completion", storage.ErrNotFound, http.StatusBadRequest},
		{"confirm", "confirm", storage.ErrNotFound, http.StatusBadRequest},
		{"lookup failure", "submit", errors.New("storage unavailable"), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, up := setupDeviceVerificationHandler(t)
			deviceCode, userCode := issueDeviceCode(t, h)

			var submitRec *httptest.ResponseRecorder
			var state, confirmToken string
			if tt.step != "submit" {
				submitRec, state = submitDeviceUserCode(t, h, up, userCode)
			}
			callback := func() *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+state, bindingCookieFrom(t, submitRec, state)))
				return rec
			}
			if tt.step == "confirm" {
				rec := callback()
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				confirmToken = extractConfirmToken(t, rec.Body.String())
			}
			h.storage = clientGoneStorage{Storage: h.storage, err: tt.err}

			var rec *httptest.ResponseRecorder
			switch tt.step {
			case "submit":
				rec = postDeviceUserCode(t, h, userCode)
			case "completion":
				rec = callback()
			case "confirm":
				form := url.Values{"confirm_token": {confirmToken}, "action": {"approve"}}
				req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec = httptest.NewRecorder()
				h.DeviceVerificationConfirmHandler(rec, req)
			}

			assert.Equal(t, tt.wantStatus, rec.Code, rec.Body.String())
			assert.Empty(t, rec.Header().Get("Location"))
			assert.NotContains(t, rec.Body.String(), "confirm_token")
			assert.NotContains(t, rec.Body.String(), "Device authorized")
			if tt.step == "submit" {
				assert.Empty(t, up.capturedState, "no upstream authorization URL may be built")
			}
			if tt.step != "confirm" { // confirm runs after a legitimate exchange
				assert.Empty(t, up.capturedCode, "no upstream code exchange")
			}
			device, err := h.deviceStorage.LoadDeviceRequestByDeviceCode(context.Background(), deviceCode)
			require.NoError(t, err)
			assert.Equal(t, storage.DeviceRequestStatusPending, device.Status)
		})
	}
}

// A device login started while one upstream was configured can complete on a
// replica whose config now puts another upstream first. Only the first upstream
// creates users, so completion must refuse and create no user or link.
func TestDeviceVerification_CompletionRefusesWhenUpstreamIsNoLongerFirst(t *testing.T) {
	t.Parallel()
	h, up := setupDeviceVerificationHandler(t)
	_, userCode := issueDeviceCode(t, h)
	submitRec, state := submitDeviceUserCode(t, h, up, userCode)
	cookie := bindingCookieFrom(t, submitRec, state)

	// Simulate the config change: this replica builds its resolver from a config
	// where "new-first" leads, while the pending login names "test-upstream".
	h.userResolver = NewUserResolver(h.storage, WithCreateOnlyFor("new-first"))

	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+state, cookie))

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
	_, err := h.storage.GetProviderIdentity(context.Background(), "test-upstream", "upstream-subject-1")
	assert.ErrorIs(t, err, storage.ErrNotFound, "no identity link may be created")
}

// rowSwappingStorage runs afterRead once after the first upstream token read,
// so a test can change the user's row between the login's read and its write.
type rowSwappingStorage struct {
	storage.Storage
	afterRead func()
	once      sync.Once
}

func (s *rowSwappingStorage) Unwrap() storage.Storage { return s.Storage }

func (s *rowSwappingStorage) GetUpstreamTokens(
	ctx context.Context, sessionID, providerName string,
) (*storage.UpstreamTokens, error) {
	tokens, err := s.Storage.GetUpstreamTokens(ctx, sessionID, providerName)
	s.once.Do(s.afterRead)
	return tokens, err
}

// An account conflict at the shared user row fails the confirmation with a 500
// before the device request is authorized, and the conflict is logged once at
// WARN by the store, not again as a storage failure.
//
//nolint:paralleltest // mutates the process-global slog default (slog.SetDefault)
func TestDeviceVerificationConfirmHandler_UpstreamAccountConflict(t *testing.T) {
	const (
		userID       = "user-id"
		providerName = "test-upstream"
	)
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	mem := storage.NewMemoryStorage()
	ctx := context.Background()
	require.NoError(t, mem.RegisterClient(ctx, &oauth2.DefaultClient{
		ID: "device-client", GrantTypes: []string{oauthproto.GrantTypeDeviceCode},
		Scopes: []string{"openid"}, Public: true,
	}))
	userKeyed, err := storage.NewUserKeyedUpstreamStorage(mem)
	require.NoError(t, err)

	userCtx := serveridentity.WithCanonicalUser(ctx, userID)
	row := func(rt, subject string) *storage.UpstreamTokens {
		return &storage.UpstreamTokens{
			ProviderID: providerName, AccessToken: "old-access", RefreshToken: rt,
			ExpiresAt: time.Now().Add(time.Hour), ClientID: "device-client",
			UserID: userID, UpstreamSubject: subject,
		}
	}
	require.NoError(t, userKeyed.StoreUpstreamTokens(userCtx, "seed", providerName, row("rt-current", "upstream-subject-1")))
	stor := &rowSwappingStorage{Storage: userKeyed}
	stor.afterRead = func() {
		assert.NoError(t, userKeyed.StoreUpstreamTokens(userCtx, "seed", providerName, row("rt-rotated", "someone-else")))
	}

	fositeConfig := &oauth2.Config{}
	config := &server.AuthorizationServerConfig{
		Config: fositeConfig, ScopesSupported: []string{"openid"}, DeviceFlowEnabled: true,
	}
	h, err := NewHandler(oauth2.New(stor, fositeConfig), config, stor,
		[]NamedUpstream{{Name: providerName, Provider: &mockIDPProvider{providerType: upstream.ProviderTypeOAuth2}}})
	require.NoError(t, err)

	deviceCode, userCode := issueDeviceCode(t, h)
	const confirmToken = "confirm-token"
	require.NoError(t, stor.StorePendingDeviceConfirmation(ctx, confirmToken, &storage.PendingDeviceConfirmation{
		DeviceCode: deviceCode, UserCode: userCode, ResolvedUserID: userID,
		UpstreamTokens: &storage.UpstreamTokens{
			ProviderID: providerName, AccessToken: "new-access", ExpiresAt: time.Now().Add(time.Hour),
			ClientID: "device-client", UpstreamSubject: "upstream-subject-1",
		},
	}))

	form := url.Values{"confirm_token": {confirmToken}, "action": {"approve"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.DeviceVerificationConfirmHandler(rec, req)

	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	device, err := mem.LoadDeviceRequestByDeviceCode(ctx, deviceCode)
	require.NoError(t, err)
	assert.Equal(t, storage.DeviceRequestStatusPending, device.Status, "MarkDeviceRequestAuthorized must not run")
	assert.NotContains(t, logs.String(), "failed to store upstream tokens")
	const conflictMsg = "kept upstream row of a different account"
	assert.Equal(t, 1, strings.Count(logs.String(), conflictMsg))
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, conflictMsg) {
			assert.Contains(t, line, "level=WARN")
			assert.NotContains(t, line, "user_id=")
		}
	}
}

func TestDeviceVerification_BindingMismatchWithoutSwapperIsForbidden(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, up := setupDeviceVerificationHandler(t)

	now := time.Now()
	require.NoError(t, h.storage.CreateUser(ctx, &storage.User{ID: "initial-user", CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, h.storage.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
		UserID: "initial-user", ProviderID: "test-upstream", ProviderSubject: "upstream-subject-1",
		Issuer: "https://old-idp.example.com", SubjectClaim: "sub", LinkedAt: now, LastUsedAt: now,
	}))
	h.userResolver = NewUserResolver(nonSwappingUserStorage{UserStorage: h.storage},
		WithCreateOnlyFor("test-upstream"),
		WithIdentityBinding("test-upstream", "https://new-idp.example.com", "sub"),
	)

	_, userCode := issueDeviceCode(t, h)
	submitRec, state := submitDeviceUserCode(t, h, up, userCode)
	cookie := bindingCookieFrom(t, submitRec, state)

	rec := httptest.NewRecorder()
	h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+state, cookie))

	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "different issuer or subject claim")
	row, err := h.storage.GetProviderIdentity(ctx, "test-upstream", "upstream-subject-1")
	require.NoError(t, err)
	assert.Equal(t, "initial-user", row.UserID, "the row must not be replaced")
}

func TestDeviceVerification_IdentityBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := []struct {
		name          string
		initialIssuer string
		initialClaim  string
		nextIssuer    string
		nextClaim     string
		wantSameUser  bool
	}{
		{
			name:          "matching binding reuses user",
			initialIssuer: "https://idp.example.com", initialClaim: "sub",
			nextIssuer: "https://idp.example.com", nextClaim: "sub",
			wantSameUser: true,
		},
		{
			name:          "unstamped row matches and gets stamped",
			initialIssuer: "", initialClaim: "",
			nextIssuer: "https://idp.example.com", nextClaim: "sub",
			wantSameUser: true,
		},
		{
			name:          "issuer change creates new user",
			initialIssuer: "https://old-idp.example.com", initialClaim: "sub",
			nextIssuer: "https://new-idp.example.com", nextClaim: "sub",
			wantSameUser: false,
		},
		{
			name:          "claim change creates new user",
			initialIssuer: "https://idp.example.com", initialClaim: "sub",
			nextIssuer: "https://idp.example.com", nextClaim: "oid",
			wantSameUser: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, up := setupDeviceVerificationHandler(t)

			// Seed initial user and identity row.
			now := time.Now()
			require.NoError(t, h.storage.CreateUser(ctx, &storage.User{ID: "initial-user", CreatedAt: now, UpdatedAt: now}))
			require.NoError(t, h.storage.CreateProviderIdentity(ctx, &storage.ProviderIdentity{
				UserID: "initial-user", ProviderID: "test-upstream", ProviderSubject: "upstream-subject-1",
				Issuer: tc.initialIssuer, SubjectClaim: tc.initialClaim,
				LinkedAt: now, LastUsedAt: now,
			}))

			h.userResolver = NewUserResolver(h.storage,
				WithCreateOnlyFor("test-upstream"),
				WithIdentityBinding("test-upstream", tc.nextIssuer, tc.nextClaim),
			)

			_, userCode := issueDeviceCode(t, h)
			submitRec, state := submitDeviceUserCode(t, h, up, userCode)
			cookie := bindingCookieFrom(t, submitRec, state)

			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+state, cookie))
			require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

			row, err := h.storage.GetProviderIdentity(ctx, "test-upstream", "upstream-subject-1")
			require.NoError(t, err)
			assert.Equal(t, tc.nextIssuer, row.Issuer)
			assert.Equal(t, tc.nextClaim, row.SubjectClaim)
			if tc.wantSameUser {
				assert.Equal(t, "initial-user", row.UserID)
			} else {
				assert.NotEqual(t, "initial-user", row.UserID)
				oldUser, getErr := h.storage.GetUser(ctx, "initial-user")
				require.NoError(t, getErr)
				assert.Equal(t, "initial-user", oldUser.ID)
			}
		})
	}
}
