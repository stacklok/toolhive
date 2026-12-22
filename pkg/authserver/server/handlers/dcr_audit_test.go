// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
)

// runAuditedDCR sends one registration with body and contentType to a handler
// that accepts confidential clients when allowConfidential is true and whose
// storage answers RegisterClient with registerErr, and returns the response
// and the audit log.
func runAuditedDCR(t *testing.T, allowConfidential bool, body, contentType string, registerErr error) (
	*httptest.ResponseRecorder, *auditLog,
) {
	t.Helper()
	ctrl := gomock.NewController(t)
	stor := mocks.NewMockStorage(ctrl)
	stor.EXPECT().RegisterClient(gomock.Any(), gomock.Any()).DoAndReturn(
		func(context.Context, oauth2.Client) error { return registerErr }).AnyTimes()
	handler := &Handler{storage: stor, config: confidentialConfig(allowConfidential)}
	log := withTestAuditor(t, handler, &audit.Config{})

	req := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", contentType)
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
	rec := httptest.NewRecorder()
	handler.RegisterClientHandler(rec, req)
	return rec, log
}

// TestRegisterClientHandler_Audit checks the register event of a successful
// registration, an anonymous success on an open endpoint naming the issued
// client and its public metadata, and of each kind of refused or failed one.
func TestRegisterClientHandler_Audit(t *testing.T) {
	t.Parallel()

	const publicBody = `{"redirect_uris":["http://127.0.0.1:8080/callback"],"client_name":"Test App"}`
	tests := []struct {
		name        string
		body        string
		contentType string
		registerErr error
		wantCode    int
		wantOutcome string
		wantReason  any
	}{
		{
			name:        "registered",
			body:        publicBody,
			wantCode:    http.StatusCreated,
			wantOutcome: audit.OutcomeSuccess,
		},
		{
			name:        "wrong content type",
			body:        publicBody,
			contentType: "text/plain",
			wantCode:    http.StatusBadRequest,
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "invalid_client_metadata",
		},
		{
			name:        "invalid JSON",
			body:        `{`,
			wantCode:    http.StatusBadRequest,
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "invalid_client_metadata",
		},
		{
			name:        "no redirect URI",
			body:        `{"client_name":"Test App"}`,
			wantCode:    http.StatusBadRequest,
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "invalid_redirect_uri",
		},
		{
			name:        "storage fails",
			body:        publicBody,
			registerErr: errors.New("storage unavailable"),
			wantCode:    http.StatusInternalServerError,
			wantOutcome: audit.OutcomeError,
			wantReason:  "server_error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			contentType := tt.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			rec, log := runAuditedDCR(t, false, tt.body, contentType, tt.registerErr)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerClientRegister, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
				eventObject(t, event, "subjects"))
			extra := eventExtra(t, event)
			assert.Equal(t, tt.wantReason, extra[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, auditTestRequestID, extra[coreaudit.MetadataExtraKeyRequestID])

			if tt.wantOutcome != audit.OutcomeSuccess {
				assert.Equal(t, map[string]any{"type": "client", "id": ""}, eventObject(t, event, "target"))
				assert.NotContains(t, extra, coreaudit.MetadataExtraKeyOpenEndpoint,
					"only a success carries the open endpoint mark")
			} else {
				var resp map[string]any
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				assert.Equal(t, map[string]any{
					"type":                       "client",
					"id":                         resp["client_id"],
					"client_name":                "Test App",
					"grant_types":                "authorization_code refresh_token",
					"token_endpoint_auth_method": "none",
				}, eventObject(t, event, "target"))
				assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])
			}
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestRegisterClientHandler_Audit_NoSecret registers a confidential client
// and checks that its register event names the client but never contains the
// client secret the response hands out.
func TestRegisterClientHandler_Audit_NoSecret(t *testing.T) {
	t.Parallel()

	rec, log := runAuditedDCR(t, true,
		`{"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
		"application/json", nil)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var resp map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	secret, _ := resp["client_secret"].(string)
	require.NotEmpty(t, secret)

	events := log.events(t)
	require.Len(t, events, 1, log.String())
	target := eventObject(t, events[0], "target")
	assert.Equal(t, resp["client_id"], target["id"])
	assert.Equal(t, "client_secret_basic", target["token_endpoint_auth_method"])
	assert.NotContains(t, log.String(), secret, "the audit log must not contain the client secret")
	audittest.NewChecker(audittest.WithSecrets(secret)).AssertConforms(t, []byte(log.String()))
}

// TestRegisterClientHandler_Audit_ClientNameSanitized registers clients whose
// names carry control, bidi, isolate and zero-width runes, run past the
// consent page's length, or hold nothing printable, and checks that the
// register event records each name as the consent page would display it, or
// leaves it out when nothing is left.
func TestRegisterClientHandler_Audit_ClientNameSanitized(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		clientName string
		want       string // empty: no client_name key
	}{
		{
			name:       "control bidi and zero-width runes stripped",
			clientName: `Good\u0007 App\u202eexe.\u200bevil`,
			want:       "Good Appexe.evil",
		},
		{
			name:       "isolates and byte order mark stripped",
			clientName: `\ufeffA\u2066B\u2067C\u2068D\u2069E`,
			want:       "ABCDE",
		},
		{
			// The consent page's width does not apply: the name is kept
			// whole below the event builder's own cap.
			name:       "name longer than the consent page shows kept whole",
			clientName: strings.Repeat("é", maxConsentTextRunes+5),
			want:       strings.Repeat("é", maxConsentTextRunes+5),
		},
		{
			name:       "padded name trimmed",
			clientName: `  My App\u00a0`,
			want:       "My App",
		},
		{
			name:       "only format runes leaves no name",
			clientName: `\u200b\u202e\ufeff\u2066`,
		},
		{
			name:       "only whitespace leaves no name",
			clientName: `   \u00a0\u2003`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body := `{"redirect_uris":["http://127.0.0.1:8080/callback"],"client_name":"` + tt.clientName + `"}`
			rec, log := runAuditedDCR(t, false, body, "application/json", nil)
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			target := eventObject(t, events[0], "target")
			if tt.want == "" {
				assert.NotContains(t, target, "client_name")
				return
			}
			got, _ := target["client_name"].(string)
			assert.True(t, utf8.ValidString(got), "client_name must be valid UTF-8")
			assert.Equal(t, tt.want, got)
		})
	}
}
