// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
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
