// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package obo

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

// identityWithClaims returns an identity with the subject testSubject and claims.
func identityWithClaims(claims map[string]any) *auth.Identity {
	return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: testSubject, Claims: claims}}
}

func TestNewInteractionRequiredAuditEvent(t *testing.T) {
	t.Parallel()

	const component = "test-component"
	source := audit.EventSource{Type: audit.SourceTypeNetwork, Value: "203.0.113.7"}
	exErr := &entra.ExchangeError{
		Kind:        entra.KindInteractionRequired,
		OAuthError:  "interaction_required",
		Description: "AADSTS50079: proof-up required",
		Claims:      "CLAIMS-BLOB",
		HTTPStatus:  http.StatusBadRequest,
	}
	entraExtra := map[string]any{
		"reason":                   "interaction_required",
		"oauth_error":              "interaction_required",
		"http_status":              http.StatusBadRequest,
		"claims_challenge_present": true,
	}
	withOID := identityWithClaims(map[string]any{"oid": testOID})
	wantUser := map[string]string{"principal_kind": "user", "user_id": testOID}

	tests := []struct {
		name         string
		identity     *auth.Identity
		err          error
		wantSubjects map[string]string
		wantExtra    map[string]any
	}{
		{name: "entra error with identity", identity: withOID, err: exErr, wantSubjects: wantUser, wantExtra: entraExtra},
		{
			name:         "wrapped entra error is still unwrapped",
			identity:     withOID,
			err:          fmt.Errorf("strategy: %w", exErr),
			wantSubjects: wantUser,
			wantExtra:    entraExtra,
		},
		{name: "nil identity records no subject", identity: nil, err: exErr, wantExtra: entraExtra},
		{
			name:         "non-entra error records only the reason",
			identity:     withOID,
			err:          errors.New("some other failure"),
			wantSubjects: wantUser,
			wantExtra:    map[string]any{"reason": "interaction_required"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			event := NewInteractionRequiredAuditEvent(source, component, tt.identity, testTarget, tt.err)

			assert.Equal(t, AuditEventType, event.Type)
			assert.Equal(t, audit.OutcomeDenied, event.Outcome)
			assert.Equal(t, component, event.Component)
			assert.Equal(t, source, event.Source)
			assert.Equal(t, map[string]string{"audience": testTarget}, event.Target)
			if tt.wantSubjects == nil {
				assert.Empty(t, event.Subjects)
			} else {
				assert.Equal(t, tt.wantSubjects, event.Subjects)
			}
			assert.Equal(t, tt.wantExtra, event.Metadata.Extra)
		})
	}
}

// TestNewInteractionRequiredAuditEvent_UserIDFromOID verifies the actor is the
// Entra object id, and that sub, which differs per application, is not recorded.
func TestNewInteractionRequiredAuditEvent_UserIDFromOID(t *testing.T) {
	t.Parallel()

	identity := identityWithClaims(map[string]any{"oid": testOID, "preferred_username": "ada@example.com"})
	identity.Name = "Ada Lovelace"

	event := NewInteractionRequiredAuditEvent(
		audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil)

	assert.Equal(t, map[string]string{
		"user_id":        testOID,
		"principal_kind": "user",
		"user":           "Ada Lovelace",
	}, event.Subjects)
	assert.NotContains(t, event.Subjects, "sub")
	assert.NotContains(t, event.Subjects, testSubject)
}

// TestNewInteractionRequiredAuditEvent_UserIDFromUpstreamSubject verifies that a
// token the authorization server issued, which has no oid, is named by its
// upstream_subject claim when that claim is keyed on oid.
func TestNewInteractionRequiredAuditEvent_UserIDFromUpstreamSubject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		claim      any
		wantUserID string
	}{
		{
			name: "decoded JSON claim keyed on oid",
			claim: map[string]any{
				"iss": "https://login.microsoftonline.com/tenant/v2.0", "claim": "oid", "value": testOID,
			},
			wantUserID: testOID,
		},
		{
			name: "string map claim keyed on oid",
			claim: map[string]string{
				"iss": "https://login.microsoftonline.com/tenant/v2.0", "claim": "oid", "value": testOID,
			},
			wantUserID: testOID,
		},
		{
			name: "claim keyed on sub is not an object id",
			claim: map[string]any{
				"iss": "https://login.microsoftonline.com/tenant/v2.0", "claim": "sub", "value": "per-app-sub",
			},
		},
		{name: "claim of an unexpected shape", claim: "not-a-map"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := identityWithClaims(map[string]any{claimnames.UpstreamSubjectKey: tt.claim})
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil)

			assert.Equal(t, tt.wantUserID, event.Subjects["user_id"])
			assert.Equal(t, "user", event.Subjects["principal_kind"])
		})
	}
}

// TestNewInteractionRequiredAuditEvent_NoOIDNoUserID verifies an identity with
// no object id still gets an event, as a user without a user_id.
func TestNewInteractionRequiredAuditEvent_NoOIDNoUserID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		identity *auth.Identity
	}{
		{name: "no claims", identity: &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: testSubject}}},
		{name: "empty oid", identity: identityWithClaims(map[string]any{"oid": ""})},
		{name: "oid of the wrong type", identity: identityWithClaims(map[string]any{"oid": 42})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", tt.identity, testTarget, nil)

			assert.Equal(t, map[string]string{"principal_kind": "user"}, event.Subjects)
			assert.Equal(t, audit.OutcomeDenied, event.Outcome)
		})
	}
}

// TestNewInteractionRequiredAuditEvent_UnknownOAuthErrorIsOther verifies the
// event holds an OAuth error code only when the exchanger classifies it.
func TestNewInteractionRequiredAuditEvent_UnknownOAuthErrorIsOther(t *testing.T) {
	t.Parallel()

	tests := []struct {
		oauthError string
		want       string
	}{
		{oauthError: "interaction_required", want: "interaction_required"},
		{oauthError: "invalid_grant", want: "invalid_grant"},
		{oauthError: "invalid_client", want: "invalid_client"},
		{oauthError: "unauthorized_client", want: "unauthorized_client"},
		{oauthError: "AADSTS50079: free text from the provider", want: "other"},
		{oauthError: "", want: "other"},
	}

	for _, tt := range tests {
		t.Run(tt.oauthError, func(t *testing.T) {
			t.Parallel()

			err := &entra.ExchangeError{
				Kind: entra.KindInteractionRequired, OAuthError: tt.oauthError, HTTPStatus: http.StatusBadRequest,
			}
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", nil, testTarget, err)

			assert.Equal(t, tt.want, event.Metadata.Extra["oauth_error"])
		})
	}
}
