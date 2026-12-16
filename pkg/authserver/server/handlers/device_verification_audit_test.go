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
)

func TestDeviceVerification_Audit_Refusal(t *testing.T) {
	t.Parallel()
	h, _ := setupDeviceVerificationHandler(t)
	log := withTestAuditor(t, h, &audit.Config{})
	deviceCode, userCode := issueDeviceCode(t, h)
	const wrongCode = "ZZZZ-9999"

	rec := postDeviceUserCode(t, h, wrongCode)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	events := log.events(t)
	require.Len(t, events, 1)
	event := events[0]
	assert.Equal(t, audit.EventTypeAuthServerDeviceAuthorizationApprove, event["type"])
	assert.Equal(t, audit.OutcomeDenied, event["outcome"])
	assert.Equal(t, "invalid_user_code", eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
	assert.Equal(t, map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
		eventObject(t, event, "subjects"))
	assert.Equal(t, map[string]any{"type": "device_request", "id": ""}, eventObject(t, event, "target"))

	written := log.String()
	for name, secret := range map[string]string{
		"submitted code":             wrongCode,
		"submitted code, unhyphened": strings.ReplaceAll(wrongCode, "-", ""),
		"pending user code":          userCode,
		"device code":                deviceCode,
	} {
		assert.NotContains(t, written, secret, "the audit log must not contain the %s", name)
	}
}

func TestDeviceVerification_Audit_Decision(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		action      string
		wantOutcome string
		wantReason  any
	}{
		{action: "approve", wantOutcome: audit.OutcomeSuccess},
		{action: "deny", wantOutcome: audit.OutcomeDenied, wantReason: "access_denied"},
	} {
		t.Run(tt.action, func(t *testing.T) {
			t.Parallel()
			h, mockUpstream := setupDeviceVerificationHandler(t)
			log := withTestAuditor(t, h, &audit.Config{})
			deviceCode, userCode := issueDeviceCode(t, h)

			submitRec, state := submitDeviceUserCode(t, h, mockUpstream, userCode)
			callbackRec := httptest.NewRecorder()
			h.CallbackHandler(callbackRec, newCallbackRequest("code=upstream-code&state="+state,
				bindingCookieFrom(t, submitRec, state)))
			require.Equal(t, http.StatusOK, callbackRec.Code, callbackRec.Body.String())
			confirmToken := extractConfirmToken(t, callbackRec.Body.String())

			form := url.Values{"confirm_token": {confirmToken}, "action": {tt.action}}
			req := httptest.NewRequest(http.MethodPost, "/oauth/device/confirm", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h.DeviceVerificationConfirmHandler(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 3, log.String())
			assert.Equal(t, audit.EventTypeAuthServerUserCreate, events[0]["type"])
			assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, events[1]["type"])
			assert.Equal(t, "sign_in", eventObject(t, events[1], "target")["leg"])
			decision := events[2]
			assert.Equal(t, audit.EventTypeAuthServerDeviceAuthorizationApprove, decision["type"])
			assert.Equal(t, tt.wantOutcome, decision["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, decision)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{"type": "device_request", "id": deviceRequestID(deviceCode)},
				eventObject(t, decision, "target"))

			userID := eventObject(t, events[0], "subjects")[coreaudit.SubjectKeyUserID]
			require.NotEmpty(t, userID)
			for _, event := range events {
				subjects := eventObject(t, event, "subjects")
				assert.Equal(t, userID, subjects[coreaudit.SubjectKeyUserID], "every event names the signed-in user")
				assert.Equal(t, "device-client", subjects[coreaudit.SubjectKeyClientID])
			}
			written := log.String()
			for _, secret := range []string{deviceCode, userCode, confirmToken} {
				assert.NotContains(t, written, secret)
			}
		})
	}
}

// TestDeviceVerification_Audit_LoginFailures drives the device-flow login's
// failure call sites: each writes one refusal of the login leg, by an
// anonymous actor, and no user or login event.
func TestDeviceVerification_Audit_LoginFailures(t *testing.T) {
	t.Parallel()

	anonymous := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
	tests := []struct {
		name string
		// exchangeErr, when set, fails the upstream code exchange.
		exchangeErr error
		// query is the callback query after state.
		query string
		// withCookie sends the binding cookie the verification page set.
		withCookie   bool
		wantCode     int
		wantReason   string
		wantSubjects map[string]any
	}{
		{
			name:         "binding mismatch on the login callback",
			query:        "code=upstream-code",
			wantCode:     http.StatusBadRequest,
			wantReason:   "state_mismatch",
			wantSubjects: anonymous,
		},
		{
			name:         "binding mismatch on an upstream error",
			query:        "error=access_denied",
			wantCode:     http.StatusBadRequest,
			wantReason:   "state_mismatch",
			wantSubjects: anonymous,
		},
		{
			name:         "upstream error on a pending device login",
			query:        "error=access_denied",
			withCookie:   true,
			wantCode:     http.StatusOK, // the denied page
			wantReason:   "upstream_error",
			wantSubjects: anonymous,
		},
		{
			// The device request is known by then, so the refusal names its
			// client.
			name:        "failed code exchange",
			exchangeErr: errors.New("upstream token endpoint down"),
			query:       "code=upstream-code",
			withCookie:  true,
			wantCode:    http.StatusInternalServerError,
			wantReason:  "exchange_failed",
			wantSubjects: map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      "device-client",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, mockUpstream := setupDeviceVerificationHandler(t)
			mockUpstream.exchangeErr = tt.exchangeErr
			log := withTestAuditor(t, h, &audit.Config{})
			deviceCode, userCode := issueDeviceCode(t, h)

			submitRec, state := submitDeviceUserCode(t, h, mockUpstream, userCode)
			var cookies []*http.Cookie
			if tt.withCookie {
				cookies = append(cookies, bindingCookieFrom(t, submitRec, state))
			}
			rec := httptest.NewRecorder()
			h.CallbackHandler(rec, newCallbackRequest(tt.query+"&state="+state, cookies...))
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, event["type"])
			assert.Equal(t, audit.OutcomeDenied, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, tt.wantSubjects, eventObject(t, event, "subjects"))
			assert.Equal(t, map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
				eventObject(t, event, "target"))
			audittest.NewChecker(audittest.WithSecrets(deviceCode, userCode)).AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestDeviceVerification_Audit_RepeatLogin pins that a second device login of
// the same upstream identity resolves the user the first one created and
// writes no second user.create.
func TestDeviceVerification_Audit_RepeatLogin(t *testing.T) {
	t.Parallel()
	h, mockUpstream := setupDeviceVerificationHandler(t)
	log := withTestAuditor(t, h, &audit.Config{})

	for range 2 {
		_, userCode := issueDeviceCode(t, h)
		submitRec, state := submitDeviceUserCode(t, h, mockUpstream, userCode)
		rec := httptest.NewRecorder()
		h.CallbackHandler(rec, newCallbackRequest("code=upstream-code&state="+state, bindingCookieFrom(t, submitRec, state)))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}

	events := log.events(t)
	created := eventsOfType(events, audit.EventTypeAuthServerUserCreate)
	require.Len(t, created, 1, "only the first login creates the user: %s", log.String())
	logins := eventsOfType(events, audit.EventTypeAuthServerUpstreamLoginComplete)
	require.Len(t, logins, 2, "each login writes one upstream login event")
	userID := eventObject(t, created[0], "subjects")[coreaudit.SubjectKeyUserID]
	require.NotEmpty(t, userID)
	for _, login := range logins {
		assert.Equal(t, audit.OutcomeSuccess, login["outcome"])
		assert.Equal(t, legSignIn, eventObject(t, login, "target")[auditKeyLeg], "a device login is a sign-in leg")
		assert.Equal(t, userID, eventObject(t, login, "subjects")[coreaudit.SubjectKeyUserID], "both logins resolve one user")
	}
	audittest.NewChecker().AssertConforms(t, []byte(log.String()))
}
