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
			// The limiter's temporarily_unavailable is a 503, so the refusal
			// is written as outcome error.
			name: "authorize rate limit",
			prepare: func(t *testing.T, h *Handler, _ *testStorageState) string {
				t.Helper()
				h.authorizeLimiter = rate.NewLimiter(0, 0)
				return validAuthorizeParams().Encode()
			},
			wantOutcome:  audit.OutcomeError,
			wantReason:   "temporarily_unavailable",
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

	t.Run("an accepted request writes no event here", func(t *testing.T) {
		t.Parallel()
		handler, _, log := auditedHandlerTestSetup(t)
		rec := httptest.NewRecorder()
		handler.AuthorizeHandler(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+validAuthorizeParams().Encode(), nil))
		require.Equal(t, http.StatusOK, rec.Code, "the consent page")
		assert.Empty(t, log.String())
	})
}
