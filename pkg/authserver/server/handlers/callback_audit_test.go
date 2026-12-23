// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// eventsOfType returns the events of eventType among events.
func eventsOfType(events []map[string]any, eventType string) []map[string]any {
	var out []map[string]any
	for _, event := range events {
		if event["type"] == eventType {
			out = append(out, event)
		}
	}
	return out
}

// secondLegPending is the pending authorization of provider-2's leg of a
// two-upstream chain whose first leg resolved userID.
func secondLegPending(state, sessionID, userID string) *storage.PendingAuthorization {
	return &storage.PendingAuthorization{
		ClientID:             testAuthClientID,
		RedirectURI:          testAuthRedirectURI,
		State:                "client-original-state",
		PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		PKCEMethod:           "S256",
		Scopes:               []string{"openid", "profile"},
		InternalState:        state,
		UpstreamPKCEVerifier: "second-leg-pkce-verifier-98765432109876543210",
		UpstreamProviderName: "provider-2",
		SessionID:            sessionID,
		ChainUpstreams:       []string{"provider-1", "provider-2"},
		ResolvedUserID:       userID,
		CreatedAt:            time.Now(),
	}
}

// seedFirstLegTokens stores provider-1's row of the chain's session, as its
// completed first leg would have.
func seedFirstLegTokens(storState *testStorageState, sessionID, userID string) {
	storState.upstreamTokens[sessionID+":provider-1"] = &storage.UpstreamTokens{
		ProviderID:   "provider-1",
		AccessToken:  "provider1-access-token",
		RefreshToken: "provider1-refresh-token",
		ExpiresAt:    time.Now().Add(time.Hour),
		ClientID:     testAuthClientID,
		UserID:       userID,
	}
}

func TestCallbackHandler_Audit_SignIn(t *testing.T) {
	t.Parallel()
	handler, storState, _ := handlerTestSetup(t)
	log := withTestAuditor(t, handler, &audit.Config{})

	cookie := bindPending(t, storState, testInternalState, newSeededPending(testInternalState))
	rec := httptest.NewRecorder()
	handler.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+testInternalState, cookie))
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	events := log.events(t)
	require.Len(t, events, 3, "user creation, the login leg and the code")
	created, login, code := events[0], events[1], events[2]
	assert.Equal(t, audit.EventTypeAuthServerUserCreate, created["type"])
	assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, login["type"])
	assert.Equal(t, audit.EventTypeAuthServerAuthCodeIssue, code["type"])

	userID := eventObject(t, created, "subjects")[coreaudit.SubjectKeyUserID]
	require.NotEmpty(t, userID)
	for _, event := range events {
		assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
		assert.Equal(t, map[string]any{
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
			coreaudit.SubjectKeyUserID:        userID,
			coreaudit.SubjectKeyIssuer:        handler.config.GetAccessTokenIssuer(),
			coreaudit.SubjectKeyClientID:      testAuthClientID,
		}, eventObject(t, event, "subjects"))
	}
	assert.Equal(t, map[string]any{"type": "user", "id": userID, "upstream_provider": "test-upstream"},
		eventObject(t, created, "target"))
	assert.Equal(t, map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream", "leg": "sign_in"},
		eventObject(t, login, "target"))
	codeTarget := eventObject(t, code, "target")
	assert.Equal(t, "authorize_request", codeTarget["type"])
	assert.NotEmpty(t, codeTarget["id"])
	assert.Equal(t, "openid", codeTarget["scope"])

	location, err := rec.Result().Location()
	require.NoError(t, err)
	issued := location.Query().Get("code")
	require.NotEmpty(t, issued)
	assert.NotContains(t, log.String(), issued, "the event never records the code")
	audittest.NewChecker(audittest.WithSecrets(issued)).AssertConforms(t, []byte(log.String()))

	// A second sign-in of the same identity creates no user.
	second := newSeededPending("second-state")
	second.SessionID = "session-second"
	cookie = bindPending(t, storState, "second-state", second)
	rec = httptest.NewRecorder()
	handler.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state=second-state", cookie))
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())
	assert.Len(t, eventsOfType(log.events(t), audit.EventTypeAuthServerUserCreate), 1)
	assert.Len(t, eventsOfType(log.events(t), audit.EventTypeAuthServerUpstreamLoginComplete), 2)
}

func TestCallbackHandler_Audit_ConnectLeg(t *testing.T) {
	t.Parallel()
	handler, storState, _, _ := multiUpstreamTestSetup(t)
	log := withTestAuditor(t, handler, &audit.Config{})

	const sessionID, userID, state = "chain-session", "resolved-user-id", "second-leg-state"
	seedFirstLegTokens(storState, sessionID, userID)
	cookie := bindPending(t, storState, state, secondLegPending(state, sessionID, userID))

	rec := httptest.NewRecorder()
	handler.CallbackHandler(rec, newLegCallbackRequest(t, handler, "provider-2", "code=provider2-code&state="+state, cookie))
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	events := log.events(t)
	require.Len(t, events, 2, "the connect leg and the code; a connect leg creates no user")
	login, code := events[0], events[1]
	assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, login["type"])
	assert.Equal(t, audit.OutcomeSuccess, login["outcome"])
	assert.Equal(t, map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		eventObject(t, login, "target"))
	assert.Equal(t, audit.EventTypeAuthServerAuthCodeIssue, code["type"])
	wantSubjects := map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
		coreaudit.SubjectKeyUserID:        userID,
		coreaudit.SubjectKeyIssuer:        handler.config.GetAccessTokenIssuer(),
		coreaudit.SubjectKeyClientID:      testAuthClientID,
	}
	assert.Equal(t, wantSubjects, eventObject(t, login, "subjects"), "the signed-in user connected the upstream")
	assert.Equal(t, wantSubjects, eventObject(t, code, "subjects"))
}

func TestCallbackHandler_Audit_Failures(t *testing.T) {
	t.Parallel()

	anonymous := map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
		coreaudit.SubjectKeyClientID:      testAuthClientID,
	}
	tests := []struct {
		name         string
		multi        bool
		send         func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder
		wantOutcome  string
		wantReason   string
		wantSubjects map[string]any
		wantTarget   map[string]any
		// wantType is the event type, upstream_login.complete when empty.
		wantType string
	}{
		{
			name: "upstream error on the first leg",
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				cookie := bindPending(t, s, testInternalState, newSeededPending(testInternalState))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("error=access_denied&state="+testInternalState, cookie))
				return rec
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "upstream_error",
			wantSubjects: anonymous,
			wantTarget:   map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
		},
		{
			name:  "upstream error on a later leg",
			multi: true,
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				cookie := bindPending(t, s, "second-leg-state", secondLegPending("second-leg-state", "chain-session", "resolved-user-id"))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newLegCallbackRequest(t, h, "provider-2", "error=access_denied&state=second-leg-state", cookie))
				return rec
			},
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "upstream_error",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				coreaudit.SubjectKeyUserID:        "resolved-user-id",
				coreaudit.SubjectKeyIssuer:        "http://test-auth-issuer",
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			},
			wantTarget: map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		},
		{
			name: "failed upstream code exchange",
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				h.upstreams[0].Provider.(*mockIDPProvider).exchangeErr = errors.New("upstream token endpoint down")
				cookie := bindPending(t, s, testInternalState, newSeededPending(testInternalState))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+testInternalState, cookie))
				return rec
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "exchange_failed",
			wantSubjects: anonymous,
			wantTarget:   map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
		},
		{
			// Only another upstream may create users, so the new identity is
			// refused after its upstream login succeeded.
			name: "user resolution refused on the first leg",
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				h.userResolver = NewUserResolver(h.storage, WithCreateOnlyFor("another-upstream"))
				cookie := bindPending(t, s, testInternalState, newSeededPending(testInternalState))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+testInternalState, cookie))
				return rec
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "upstream_cannot_create_users",
			wantSubjects: anonymous,
			wantTarget:   map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
		},
		{
			name:  "failed upstream code exchange on a later leg",
			multi: true,
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				h.upstreams[1].Provider.(*mockIDPProvider).exchangeErr = errors.New("upstream token endpoint down")
				cookie := bindPending(t, s, "second-leg-state", secondLegPending("second-leg-state", "chain-session", "resolved-user-id"))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newLegCallbackRequest(t, h, "provider-2", "code=provider2-code&state=second-leg-state", cookie))
				return rec
			},
			wantOutcome: audit.OutcomeFailure,
			wantReason:  "exchange_failed",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				coreaudit.SubjectKeyUserID:        "resolved-user-id",
				coreaudit.SubjectKeyIssuer:        "http://test-auth-issuer",
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			},
			wantTarget: map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "provider-2", "leg": "connect"},
		},
		{
			// A record still awaiting consent is checked by the consent form,
			// not by an upstream callback, so its binding mismatch is a
			// consent refusal rather than a login refusal.
			name: "browser binding mismatch on a record awaiting consent",
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				pending := newSeededPending(testInternalState)
				bindPending(t, s, testInternalState, pending)
				pending.ConsentStage = storage.ConsentStageAwaiting
				req := consentRequest(testInternalState, "approve", testAuthIssuer, nil)
				req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
				rec := httptest.NewRecorder()
				h.ConsentHandler(rec, req)
				require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				require.Contains(t, rec.Body.String(), "browser that started it", "the binding check refused it")
				require.Contains(t, s.pendingAuths, testInternalState, "an unbound request keeps the record")
				return rec
			},
			wantType:     audit.EventTypeAuthServerConsentDecide,
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "state_mismatch",
			wantSubjects: anonymous,
			wantTarget:   map[string]any{"type": "pending_authorization", "id": ""},
		},
		{
			name: "browser binding mismatch",
			send: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				bindPending(t, s, testInternalState, newSeededPending(testInternalState))
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+testInternalState))
				return rec
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "state_mismatch",
			wantSubjects: anonymous,
			wantTarget:   map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
		},
		{
			name: "unknown state",
			send: func(t *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				rec := httptest.NewRecorder()
				h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state=unknown-state"))
				return rec
			},
			wantOutcome:  audit.OutcomeDenied,
			wantReason:   "state_mismatch",
			wantSubjects: map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
			wantTarget:   map[string]any{"type": "upstream_login", "id": ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState := func() (*Handler, *testStorageState) {
				if tt.multi {
					h, s, _, _ := multiUpstreamTestSetup(t)
					return h, s
				}
				h, s, _ := handlerTestSetup(t)
				return h, s
			}()
			log := withTestAuditor(t, handler, &audit.Config{})

			tt.send(t, handler, storState)

			events := log.events(t)
			require.Len(t, events, 1, "one event for the failed leg, and no code: %s", log.String())
			event := events[0]
			wantType := tt.wantType
			if wantType == "" {
				wantType = audit.EventTypeAuthServerUpstreamLoginComplete
			}
			assert.Equal(t, wantType, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, tt.wantSubjects, eventObject(t, event, "subjects"))
			assert.Equal(t, tt.wantTarget, eventObject(t, event, "target"))
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}
