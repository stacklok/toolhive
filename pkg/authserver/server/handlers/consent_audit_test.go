// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// TestConsentHandler_Audit posts each decision on the consent page of an
// authorization and checks its consent event: the anonymous actor naming the
// client, the authorization's session id, outcome success for an approval
// that redirected upstream (with remember_consent when it is remembered) and
// a refusal for a decline. An approval whose upstream start fails writes no
// event.
func TestConsentHandler_Audit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		decision string
		// remember serves the page from an https base URL with remembered
		// consent storage and posts remember=1.
		remember bool
		// failStart makes the upstream authorization URL fail.
		failStart   bool
		wantCode    int
		wantEvent   bool
		wantOutcome string
		wantReason  any
	}{
		{name: "approve", decision: "approve", wantCode: http.StatusSeeOther,
			wantEvent: true, wantOutcome: audit.OutcomeSuccess},
		{name: "approve and remember", decision: "approve", remember: true, wantCode: http.StatusSeeOther,
			wantEvent: true, wantOutcome: audit.OutcomeSuccess},
		{name: "deny", decision: "deny", wantCode: http.StatusSeeOther,
			wantEvent: true, wantOutcome: audit.OutcomeDenied, wantReason: "access_denied"},
		{name: "approve but the upstream start fails", decision: "approve", failStart: true,
			wantCode: http.StatusSeeOther},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, state, upstream, handle, cookie, _ := startConsentTestWithBase(t, tt.remember)
			pending, ok := state.pendingAuths[handle]
			require.True(t, ok)
			sessionID := pending.SessionID
			log := withTestAuditor(t, h, &audit.Config{})
			if tt.failStart {
				upstream.authURLErr = errors.New("upstream unavailable")
			}

			req := consentRequest(handle, tt.decision, testAuthIssuer, cookie)
			if tt.remember {
				mem := storage.NewMemoryStorage()
				t.Cleanup(func() { require.NoError(t, mem.Close()) })
				h.rememberedStorage = mem
				req = rememberConsentRequest(handle, cookie)
			}
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			rec := httptest.NewRecorder()
			h.ConsentHandler(rec, req)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			if !tt.wantEvent {
				assert.Empty(t, log.String(), "a failed upstream start writes no consent event")
				return
			}
			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerConsentDecide, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			}, eventObject(t, event, "subjects"))
			wantTarget := wantPendingAuthorizationTarget(sessionID, "openid")
			if tt.remember {
				wantTarget["remember_consent"] = "true"
			}
			assert.Equal(t, wantTarget, eventObject(t, event, "target"),
				"the consent event names the authorization by the session id /oauth/authorize stored")
			assert.NotContains(t, log.String(), handle, "the event never names the consent handle")
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestConsentHandler_Audit_Refusals posts consent forms the handler refuses
// before taking the decision, and checks each writes one consent refusal that
// names no authorization: anonymous, naming the authorization's client once
// the form's handle loaded one.
func TestConsentHandler_Audit_Refusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		// request builds the form from the page's handle and binding cookie.
		request func(handle string, cookie *http.Cookie) *http.Request
		// prepare changes the stored authorization before the post.
		prepare      func(pending *storage.PendingAuthorization)
		wantCode     int
		wantReason   string
		wantClientID bool
	}{
		{
			name: "cross-site origin",
			request: func(handle string, cookie *http.Cookie) *http.Request {
				return consentRequest(handle, "approve", "https://evil.example.com", cookie)
			},
			wantCode:   http.StatusForbidden,
			wantReason: "invalid_origin",
		},
		{
			name: "malformed form",
			request: func(handle string, cookie *http.Cookie) *http.Request {
				return consentRequest(handle, "maybe", testAuthIssuer, cookie)
			},
			wantCode:   http.StatusBadRequest,
			wantReason: "invalid_request",
		},
		{
			name: "unknown handle",
			request: func(_ string, cookie *http.Cookie) *http.Request {
				return consentRequest("unknown-handle", "approve", testAuthIssuer, cookie)
			},
			wantCode:   http.StatusBadRequest,
			wantReason: "invalid_request",
		},
		{
			name: "browser that did not start the authorization",
			request: func(handle string, _ *http.Cookie) *http.Request {
				return consentRequest(handle, "approve", testAuthIssuer, nil)
			},
			wantCode:     http.StatusBadRequest,
			wantReason:   "state_mismatch",
			wantClientID: true,
		},
		{
			name: "authorization no longer awaiting consent",
			request: func(handle string, cookie *http.Cookie) *http.Request {
				return consentRequest(handle, "approve", testAuthIssuer, cookie)
			},
			prepare: func(pending *storage.PendingAuthorization) {
				pending.ConsentStage = storage.ConsentStageApproved
			},
			wantCode:     http.StatusBadRequest,
			wantReason:   "invalid_request",
			wantClientID: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, state, _, handle, cookie, _ := startConsentTestWithBase(t, false)
			if tt.prepare != nil {
				pending, ok := state.pendingAuths[handle]
				require.True(t, ok)
				tt.prepare(pending)
			}
			log := withTestAuditor(t, h, &audit.Config{})

			req := tt.request(handle, cookie)
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			rec := httptest.NewRecorder()
			h.ConsentHandler(rec, req)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerConsentDecide, event["type"])
			assert.Equal(t, audit.OutcomeDenied, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			wantSubjects := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
			if tt.wantClientID {
				wantSubjects[coreaudit.SubjectKeyClientID] = testAuthClientID
			}
			assert.Equal(t, wantSubjects, eventObject(t, event, "subjects"))
			assert.Equal(t, map[string]any{"type": "pending_authorization", "id": ""}, eventObject(t, event, "target"),
				"a refused form names no authorization")
			assert.NotContains(t, eventExtra(t, event), coreaudit.MetadataExtraKeyOpenEndpoint,
				"a refusal carries no open-endpoint mark")
			assert.NotContains(t, log.String(), handle, "the event never names the consent handle")
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// rememberConsentRequest is consentRequest for an approval with remember=1,
// posted from the https base URL startConsentTestWithBase serves the page on.
func rememberConsentRequest(handle string, cookie *http.Cookie) *http.Request {
	form := url.Values{"handle": {handle}, "decision": {"approve"}, "remember": {"1"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://auth.example.com")
	req.AddCookie(cookie)
	return req
}
