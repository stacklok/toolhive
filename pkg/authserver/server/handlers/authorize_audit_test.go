// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/internal/spiffetest"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// validAuthorizeParams returns the query of an /oauth/authorize request the
// test handler accepts.
func validAuthorizeParams() url.Values {
	return url.Values{
		"client_id":             {testAuthClientID},
		"redirect_uri":          {testAuthRedirectURI},
		"response_type":         {"code"},
		"state":                 {"client-state"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid"},
	}
}

func TestAuthorizeHandler_Audit_Refusals(t *testing.T) {
	t.Parallel()

	with := func(edit func(url.Values)) string {
		params := validAuthorizeParams()
		edit(params)
		return params.Encode()
	}
	enc := base64.RawURLEncoding.EncodeToString
	// A request object whose protected header embeds a JSON Web Key, which
	// rejectUnsafeRequestObject refuses.
	unsafeRequestObject := enc([]byte(`{"alg":"RS256","jwk":{"kty":"RSA"}}`)) + "." + enc([]byte(`{}`)) + ".c2ln"
	backChannelOnlyClient := spiffetest.Client(t)
	tests := []struct {
		name  string
		query string
		// opts configure the handler's storage.
		opts []baseTestSetupOption
		// prepare, when set, changes the handler before the request and
		// returns the query to send instead of query.
		prepare func(t *testing.T, h *Handler, s *testStorageState) string
		// consentCookie sends a remembered-consent cookie.
		consentCookie bool
		wantOutcome   string
		wantReason    string
		wantClientID  string
	}{
		{
			name:         "unregistered client",
			query:        "client_id=unknown-client&redirect_uri=http://example.com",
			wantReason:   "invalid_client",
			wantClientID: "unknown-client",
		},
		{
			name:         "mismatched redirect URI",
			query:        with(func(p url.Values) { p.Set("redirect_uri", "http://evil.example.com/callback") }),
			wantReason:   "invalid_request",
			wantClientID: testAuthClientID,
		},
		{
			name:         "unsupported response type",
			query:        with(func(p url.Values) { p.Set("response_type", "token") }),
			wantReason:   "unsupported_response_type",
			wantClientID: testAuthClientID,
		},
		{
			// A token-only server serves no authorization endpoint flow, so
			// admitAuthorization refuses an otherwise valid request.
			name: "token-only server",
			prepare: func(t *testing.T, h *Handler, _ *testStorageState) string {
				t.Helper()
				h.tokenOnly = true
				return validAuthorizeParams().Encode()
			},
			wantReason:   "unsupported_response_type",
			wantClientID: testAuthClientID,
		},
		{
			name:         "two resources",
			query:        with(func(p url.Values) { p["resource"] = []string{"https://a.example.com", "https://b.example.com"} }),
			wantReason:   "invalid_target",
			wantClientID: testAuthClientID,
		},
		{
			name:       "oversized query, refused before the client is read",
			query:      with(func(p url.Values) { p.Set("state", strings.Repeat("s", MaxAuthorizeQueryLength)) }),
			wantReason: "invalid_request",
		},
		{
			name:         "unsafe request object",
			query:        with(func(p url.Values) { p.Set("request", unsafeRequestObject) }),
			wantReason:   "invalid_request_object",
			wantClientID: testAuthClientID,
		},
		{
			name: "back-channel-only client",
			prepare: func(t *testing.T, _ *Handler, s *testStorageState) string {
				t.Helper()
				s.clients[backChannelOnlyClient.GetID()] = backChannelOnlyClient
				return with(func(p url.Values) { p.Set("client_id", backChannelOnlyClient.GetID()) })
			},
			wantReason:   "invalid_client",
			wantClientID: backChannelOnlyClient.GetID(),
		},
		{
			name:         "CIMD fetch limiter refuses the client lookup",
			query:        "client_id=" + url.QueryEscape(auditTestCIMDClientID) + "&redirect_uri=http://127.0.0.1:8080/callback",
			opts:         []baseTestSetupOption{withGetClientErrorAfterCalls(0, oauth2.ErrNotFound.WithWrap(storage.ErrCIMDRateLimited))},
			wantReason:   "cimd_rate_limited",
			wantClientID: auditTestCIMDClientID,
		},
		{
			// A failed client lookup says nothing about the client, so the
			// provider answers server_error, a 5xx.
			name:         "client lookup fails",
			query:        validAuthorizeParams().Encode(),
			opts:         []baseTestSetupOption{withGetClientErrorAfterCalls(0, errors.New("storage unavailable"))},
			wantOutcome:  audit.OutcomeError,
			wantReason:   "server_error",
			wantClientID: testAuthClientID,
		},
		{
			// Storing the pending authorization fails, so nothing is stored
			// and the request is answered server_error.
			name:         "pending authorization store fails",
			query:        validAuthorizeParams().Encode(),
			opts:         []baseTestSetupOption{withStorePendingError(errors.New("storage unavailable"))},
			wantOutcome:  audit.OutcomeError,
			wantReason:   "server_error",
			wantClientID: testAuthClientID,
		},
		{
			// Reading the remembered consent the browser names fails, which
			// is never read as a missing approval.
			name: "remembered consent read fails",
			prepare: func(t *testing.T, h *Handler, _ *testStorageState) string {
				t.Helper()
				h.rememberedStorage = &failingConsentReads{}
				return validAuthorizeParams().Encode()
			},
			consentCookie: true,
			wantOutcome:   audit.OutcomeError,
			wantReason:    "server_error",
			wantClientID:  testAuthClientID,
		},
		{
			// The limiter answers 503 temporarily_unavailable, but the
			// healthy server refused the caller: a rate_limited refusal, as
			// on every other open endpoint.
			name: "authorize rate limit",
			prepare: func(t *testing.T, h *Handler, _ *testStorageState) string {
				t.Helper()
				h.authorizeLimiter = rate.NewLimiter(0, 0)
				return validAuthorizeParams().Encode()
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "rate_limited",
			wantClientID: testAuthClientID,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, log := auditedHandlerTestSetup(t, tt.opts...)
			query := tt.query
			if tt.prepare != nil {
				query = tt.prepare(t, handler, storState)
			}

			req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query, nil)
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			if tt.consentCookie {
				req.AddCookie(&http.Cookie{Name: handler.consentCookieName(), Value: "remembered-session"})
			}
			rec := httptest.NewRecorder()
			handler.AuthorizeHandler(rec, req)
			require.GreaterOrEqual(t, rec.Code, http.StatusSeeOther)

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerAuthorizationRequest, event["type"])
			wantOutcome := tt.wantOutcome
			if wantOutcome == "" {
				wantOutcome = audit.OutcomeDenied
			}
			assert.Equal(t, wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			wantSubjects := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
			if tt.wantClientID != "" {
				wantSubjects[coreaudit.SubjectKeyClientID] = tt.wantClientID
			}
			assert.Equal(t, wantSubjects, eventObject(t, event, "subjects"))
			assert.Equal(t, map[string]any{"type": "authorization_endpoint", "id": ""}, eventObject(t, event, "target"))
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// wantPendingAuthorizationTarget is the target of the test handler's
// authorization named by sessionID, requesting scope (none when empty).
func wantPendingAuthorizationTarget(sessionID, scope string) map[string]any {
	target := map[string]any{
		"type":              "pending_authorization",
		"id":                sessionID,
		"resource":          "https://api.example.com",
		"upstream_provider": "test-upstream",
		"connect":           "false",
	}
	if scope != "" {
		target["scope"] = scope
	}
	return target
}

// onlyPending returns the one pending authorization in storState.
func onlyPending(t *testing.T, storState *testStorageState) *storage.PendingAuthorization {
	t.Helper()
	require.Len(t, storState.pendingAuths, 1)
	for _, pending := range storState.pendingAuths {
		return pending
	}
	return nil
}

// TestAuthorizeHandler_Audit_Success checks that an accepted /oauth/authorize
// request writes one success by the anonymous actor on an open endpoint,
// naming the stored authorization by its session id, whether it shows the
// consent page or redirects upstream for a consent-exempt client or a
// remembered approval, and that a request whose upstream start fails writes
// none.
func TestAuthorizeHandler_Audit_Success(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		// setup returns the handler, its storage and the request to send.
		setup     func(t *testing.T) (*Handler, *testStorageState, *http.Request)
		wantCode  int
		wantEvent bool
		wantScope string
		// wantConsent is how the request settled consent (target.consent).
		wantConsent string
	}{
		{
			name: "consent page",
			setup: func(t *testing.T) (*Handler, *testStorageState, *http.Request) {
				t.Helper()
				h, state, _ := handlerTestSetup(t)
				return h, state, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+validAuthorizeParams().Encode(), nil)
			},
			wantCode:    http.StatusOK,
			wantEvent:   true,
			wantScope:   "openid",
			wantConsent: "prompt",
		},
		{
			name: "consent exempt client redirects upstream",
			setup: func(t *testing.T) (*Handler, *testStorageState, *http.Request) {
				t.Helper()
				h, state, _, _ := newConsentExemptHandler(t)
				return h, state, httptest.NewRequest(http.MethodGet,
					"/oauth/authorize?"+consentExemptAuthorizeParams(testAuthRedirectURI).Encode(), nil)
			},
			wantCode:    http.StatusSeeOther,
			wantEvent:   true,
			wantConsent: "exempt",
		},
		{
			name: "remembered approval redirects upstream",
			setup: func(t *testing.T) (*Handler, *testStorageState, *http.Request) {
				t.Helper()
				h, state, _, _, cookie := setupRememberedHandler(t)
				return h, state, rememberedAuthorizeRequest(cookie, "openid", "https://api.example.com", testAuthRedirectURI)
			},
			wantCode:    http.StatusSeeOther,
			wantEvent:   true,
			wantScope:   "openid",
			wantConsent: "remembered",
		},
		{
			name: "consent exempt client whose upstream start fails",
			setup: func(t *testing.T) (*Handler, *testStorageState, *http.Request) {
				t.Helper()
				h, state, upstream, _ := newConsentExemptHandler(t)
				upstream.authURLErr = errors.New("upstream unavailable")
				return h, state, httptest.NewRequest(http.MethodGet,
					"/oauth/authorize?"+consentExemptAuthorizeParams(testAuthRedirectURI).Encode(), nil)
			},
			wantCode: http.StatusSeeOther,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, req := tt.setup(t)
			log := withTestAuditor(t, handler, &audit.Config{})
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			rec := httptest.NewRecorder()
			handler.AuthorizeHandler(rec, req)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			if !tt.wantEvent {
				assert.Empty(t, storState.pendingAuths, "the failed start left nothing stored")
				assert.Empty(t, log.String(), "a failed upstream start writes no success")
				return
			}

			pending := onlyPending(t, storState)
			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerAuthorizationRequest, event["type"])
			assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			}, eventObject(t, event, "subjects"))
			require.NotEmpty(t, pending.SessionID)
			wantTarget := wantPendingAuthorizationTarget(pending.SessionID, tt.wantScope)
			wantTarget["consent"] = tt.wantConsent
			assert.Equal(t, wantTarget, eventObject(t, event, "target"))
			assert.Equal(t, true, eventExtra(t, event)[coreaudit.MetadataExtraKeyOpenEndpoint])
			for key := range storState.pendingAuths {
				assert.NotContains(t, log.String(), key, "the event never names a storage key")
			}
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}
