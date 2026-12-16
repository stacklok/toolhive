// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
)

// TestConsentHandler_Audit posts each decision on the consent page of an
// authorization and checks its consent event: the anonymous actor naming the
// client, the authorization's session id as the one /oauth/authorize named,
// and outcome success for an approval and a refusal for a decline.
func TestConsentHandler_Audit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		decision    string
		wantCode    int
		wantOutcome string
		wantReason  any
	}{
		{decision: "approve", wantCode: http.StatusSeeOther, wantOutcome: audit.OutcomeSuccess},
		{decision: "deny", wantCode: http.StatusSeeOther, wantOutcome: audit.OutcomeDenied, wantReason: "access_denied"},
	} {
		t.Run(tt.decision, func(t *testing.T) {
			t.Parallel()
			handler, storState, log := auditedHandlerTestSetup(t)
			page := httptest.NewRecorder()
			handler.AuthorizeHandler(page, httptest.NewRequest(http.MethodGet,
				"/oauth/authorize?"+validAuthorizeParams().Encode(), nil))
			require.Equal(t, http.StatusOK, page.Code)
			sessionID := onlyPending(t, storState).SessionID

			_, rest, ok := strings.Cut(page.Body.String(), `name="handle" value="`)
			require.True(t, ok, "consent handle missing")
			handle, _, ok := strings.Cut(rest, `"`)
			require.True(t, ok)
			req := httptest.NewRequest(http.MethodPost, "/oauth/consent",
				strings.NewReader("handle="+handle+"&decision="+tt.decision))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", testAuthIssuer)
			for _, cookie := range page.Result().Cookies() {
				req.AddCookie(cookie)
			}
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			rec := httptest.NewRecorder()
			handler.ConsentHandler(rec, req)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 2, log.String())
			assert.Equal(t, audit.EventTypeAuthServerAuthorizationRequest, events[0]["type"])
			event := events[1]
			assert.Equal(t, audit.EventTypeAuthServerConsentDecide, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			}, eventObject(t, event, "subjects"))
			assert.Equal(t, wantPendingAuthorizationTarget(sessionID, "openid"), eventObject(t, event, "target"))
			assert.Equal(t, eventObject(t, events[0], "target")["id"], eventObject(t, event, "target")["id"],
				"the consent event names the authorization the authorize event named")
			assert.NotContains(t, log.String(), handle, "the event never names the consent handle")
			// The authorize request carried no request id; check only the
			// consent line, which did.
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			audittest.NewChecker().AssertConforms(t, []byte(lines[len(lines)-1]+"\n"))
		})
	}
}
