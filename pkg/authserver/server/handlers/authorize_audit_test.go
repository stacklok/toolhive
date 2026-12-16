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
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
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
	tests := []struct {
		name         string
		query        string
		wantReason   string
		wantClientID string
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, _, log := auditedHandlerTestSetup(t)

			req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+tt.query, nil)
			req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
			rec := httptest.NewRecorder()
			handler.AuthorizeHandler(rec, req)
			require.GreaterOrEqual(t, rec.Code, http.StatusSeeOther)

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerAuthorizationRequest, event["type"])
			assert.Equal(t, audit.OutcomeDenied, event["outcome"])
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
