// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package obo

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo/entra"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

const (
	// testTenantID is the tenant the audit tests exchange against.
	testTenantID = "0a1b2c3d-0000-4000-8000-0123456789ab"
	// testOtherTenantID is another tenant, the home tenant of a guest user.
	testOtherTenantID = "0a1b2c3d-0000-4000-8000-0123456789cd"
	// testIssuer is the v2.0 issuer of testTenantID, the issuer the exchange expects.
	testIssuer = "https://login.microsoftonline.com/" + testTenantID + "/v2.0"
	// testV1Issuer is the iss claim of a v1 access token of testTenantID.
	testV1Issuer = "https://sts.windows.net/" + testTenantID + "/"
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
	withOID := identityWithClaims(map[string]any{"oid": testOID, "tid": testTenantID, "iss": testV1Issuer})
	wantUser := map[string]string{"principal_kind": "user", "user_id": testOID, "issuer": testIssuer}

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

			event := NewInteractionRequiredAuditEvent(
				source, component, tt.identity, testTarget, tt.err, WithExpectedIssuer(testIssuer))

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

	identity := identityWithClaims(map[string]any{
		"oid": testOID, "tid": testTenantID, "iss": testV1Issuer, "preferred_username": "ada@example.com",
	})
	identity.Name = "Ada Lovelace"

	event := NewInteractionRequiredAuditEvent(
		audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil,
		WithExpectedIssuer(testIssuer))

	assert.Equal(t, map[string]string{
		"user_id":        testOID,
		"issuer":         testIssuer,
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
				"iss": testIssuer, "claim": "oid", "value": testOID,
			},
			wantUserID: testOID,
		},
		{
			name: "string map claim keyed on oid",
			claim: map[string]string{
				"iss": testIssuer, "claim": "oid", "value": testOID,
			},
			wantUserID: testOID,
		},
		{
			name: "claim keyed on sub is not an object id",
			claim: map[string]any{
				"iss": testIssuer, "claim": "sub", "value": "per-app-sub",
			},
		},
		{name: "claim of an unexpected shape", claim: "not-a-map"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := identityWithClaims(map[string]any{claimnames.UpstreamSubjectKey: tt.claim})
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil,
				WithExpectedIssuer(testIssuer))

			assert.Equal(t, tt.wantUserID, event.Subjects["user_id"])
			assert.Equal(t, "user", event.Subjects["principal_kind"])
			if tt.wantUserID != "" {
				assert.Equal(t, testIssuer, event.Subjects["issuer"], "the issuer of the upstream_subject claim")
			} else {
				assert.NotContains(t, event.Subjects, "issuer")
			}
		})
	}
}

// TestNewInteractionRequiredAuditEvent_UpstreamSubjectIssuerMustMatch verifies an
// upstream_subject claim names the user only when it was issued by the tenant
// the exchange runs against.
func TestNewInteractionRequiredAuditEvent_UpstreamSubjectIssuerMustMatch(t *testing.T) {
	t.Parallel()

	claim := func(iss any) map[string]any {
		c := map[string]any{"claim": "oid", "value": testOID}
		if iss != nil {
			c["iss"] = iss
		}
		return map[string]any{claimnames.UpstreamSubjectKey: c}
	}
	tests := []struct {
		name           string
		claims         map[string]any
		expectedIssuer string
		wantUserID     string
		wantIssuer     string
	}{
		{
			name:           "matching issuer",
			claims:         claim(testIssuer),
			expectedIssuer: testIssuer,
			wantUserID:     testOID,
			wantIssuer:     testIssuer,
		},
		{
			name:           "matching issuer with a trailing slash and another case",
			claims:         claim("HTTPS://login.microsoftonline.com/" + testTenantID + "/v2.0/"),
			expectedIssuer: testIssuer,
			wantUserID:     testOID,
			wantIssuer:     testIssuer,
		},
		{
			name:           "issuer of another tenant",
			claims:         claim("https://login.microsoftonline.com/other-tenant/v2.0"),
			expectedIssuer: testIssuer,
		},
		{
			name:           "issuer that is not Entra",
			claims:         claim("https://idp.example.com"),
			expectedIssuer: testIssuer,
		},
		{name: "missing issuer", claims: claim(nil), expectedIssuer: testIssuer},
		{name: "empty issuer", claims: claim(""), expectedIssuer: testIssuer},
		{name: "issuer of the wrong type", claims: claim(42), expectedIssuer: testIssuer},
		{name: "no expected issuer", claims: claim(testIssuer)},
		{name: "empty issuer and no expected issuer", claims: claim("")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var opts []AuditEventOption
			if tt.expectedIssuer != "" {
				opts = append(opts, WithExpectedIssuer(tt.expectedIssuer))
			}
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c",
				identityWithClaims(tt.claims), testTarget, nil, opts...)

			assert.Equal(t, audit.OutcomeDenied, event.Outcome)
			assert.Equal(t, "user", event.Subjects["principal_kind"])
			assert.Equal(t, tt.wantUserID, event.Subjects["user_id"])
			if tt.wantIssuer == "" {
				assert.NotContains(t, event.Subjects, "issuer")
			} else {
				assert.Equal(t, tt.wantIssuer, event.Subjects["issuer"], "the issuer of the upstream_subject claim")
			}
		})
	}
}

// TestNewInteractionRequiredAuditEvent_IssuerAccompaniesUserID verifies the event
// records one canonical v2.0 issuer for the tenant of the object id, exactly with
// the user_id: built from the expected issuer's authority and the tenant of the
// token's tid for an oid claim, the expected issuer for upstream_subject, and
// never copied from the token's iss.
func TestNewInteractionRequiredAuditEvent_IssuerAccompaniesUserID(t *testing.T) {
	t.Parallel()

	longAuthority := "https://gateway.example.com/" + strings.Repeat("a", 400)
	upstream := func(iss any) map[string]any {
		return map[string]any{claimnames.UpstreamSubjectKey: map[string]any{
			"iss": iss, "claim": "oid", "value": testOID,
		}}
	}
	withIssuer := func(issuer string) map[string]string {
		return map[string]string{"principal_kind": "user", "user_id": testOID, "issuer": issuer}
	}
	noIssuer := map[string]string{"principal_kind": "user", "user_id": testOID}
	noUser := map[string]string{"principal_kind": "user"}
	tests := []struct {
		name           string
		claims         map[string]any
		expectedIssuer string
		want           map[string]string
	}{
		{
			name:           "v2 token: oid, tid and the v2 iss",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID, "iss": testIssuer},
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "v1 token: the same tenant gives the same issuer as the v2 token",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID, "iss": testV1Issuer},
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "upstream_subject claim: the same issuer again",
			claims:         upstream(testIssuer),
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "token without iss",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID},
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "iss of another authority is not copied",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID, "iss": "https://evil.example.com/x/v2.0"},
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "iss that is not a string is ignored",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID, "iss": 42},
			expectedIssuer: testIssuer,
			want:           withIssuer(testIssuer),
		},
		{
			name:           "guest user: the home tenant of the token, on the configured authority",
			claims:         map[string]any{"oid": testOID, "tid": testOtherTenantID, "iss": testV1Issuer},
			expectedIssuer: testIssuer,
			want:           withIssuer("https://login.microsoftonline.com/" + testOtherTenantID + "/v2.0"),
		},
		{
			name:           "upper case tid is recorded in lower case",
			claims:         map[string]any{"oid": testOID, "tid": strings.ToUpper(testOtherTenantID)},
			expectedIssuer: testIssuer,
			want:           withIssuer("https://login.microsoftonline.com/" + testOtherTenantID + "/v2.0"),
		},
		{
			name:           "expected issuer is recorded in its canonical spelling (upstream_subject)",
			claims:         upstream("HTTPS://Login.MicrosoftOnline.com/" + testTenantID + "/v2.0/"),
			expectedIssuer: "HTTPS://Login.MicrosoftOnline.com/" + testTenantID + "/v2.0/",
			want:           withIssuer(testIssuer),
		},
		{
			name:           "expected issuer is recorded in its canonical spelling (oid)",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID},
			expectedIssuer: "HTTPS://Login.MicrosoftOnline.com/" + testTenantID + "/v2.0/",
			want:           withIssuer(testIssuer),
		},
		{
			name:           "authority with a path prefix follows the configuration",
			claims:         map[string]any{"oid": testOID, "tid": testOtherTenantID},
			expectedIssuer: "https://gateway.example.com/entra/" + testTenantID + "/v2.0",
			want:           withIssuer("https://gateway.example.com/entra/" + testOtherTenantID + "/v2.0"),
		},
		{
			name:           "tenant named by a domain in the configuration",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID},
			expectedIssuer: "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0",
			want:           withIssuer(testIssuer),
		},
		{name: "no tid", claims: map[string]any{"oid": testOID, "iss": testIssuer}, expectedIssuer: testIssuer, want: noIssuer},
		{name: "empty tid", claims: map[string]any{"oid": testOID, "tid": ""}, expectedIssuer: testIssuer, want: noIssuer},
		{name: "tid that is not a string", claims: map[string]any{"oid": testOID, "tid": 42}, expectedIssuer: testIssuer, want: noIssuer},
		{name: "tid that is not a GUID", claims: map[string]any{"oid": testOID, "tid": "contoso"}, expectedIssuer: testIssuer, want: noIssuer},
		{
			name:           "tid with a path in it",
			claims:         map[string]any{"oid": testOID, "tid": testTenantID + "/../x"},
			expectedIssuer: testIssuer,
			want:           noIssuer,
		},
		{name: "no expected issuer", claims: map[string]any{"oid": testOID, "tid": testTenantID, "iss": testIssuer}, want: noIssuer},
		{name: "expected issuer that has no tenant", claims: map[string]any{"oid": testOID, "tid": testTenantID}, expectedIssuer: "https://login.microsoftonline.com/v2.0", want: noIssuer},
		{name: "iss and tid without an oid", claims: map[string]any{"tid": testTenantID, "iss": testIssuer}, expectedIssuer: testIssuer, want: noUser},
		{
			name:           "oid that is not a GUID records no issuer",
			claims:         map[string]any{"oid": "oid-1", "tid": testTenantID},
			expectedIssuer: testIssuer,
			want:           noUser,
		},
		{
			name:           "oid of the wrong type records no issuer",
			claims:         map[string]any{"oid": 42, "tid": testTenantID},
			expectedIssuer: testIssuer,
			want:           noUser,
		},
		{
			name:           "upstream_subject value that is not a GUID records no issuer",
			claims:         map[string]any{claimnames.UpstreamSubjectKey: map[string]any{"iss": testIssuer, "claim": "oid", "value": "obj-1"}},
			expectedIssuer: testIssuer,
			want:           noUser,
		},
		{
			name:           "upstream_subject iss that is not a string",
			claims:         upstream(42),
			expectedIssuer: testIssuer,
			want:           noUser,
		},
		{
			name:           "over-long issuer on an oid claim is cut",
			claims:         map[string]any{"oid": testOID, "tid": testOtherTenantID},
			expectedIssuer: longAuthority + "/" + testTenantID + "/v2.0",
			want:           withIssuer((longAuthority + "/" + testOtherTenantID + "/v2.0")[:256]),
		},
		{
			name:           "over-long issuer on an upstream_subject claim is cut",
			claims:         upstream(longAuthority + "/" + testTenantID + "/v2.0"),
			expectedIssuer: longAuthority + "/" + testTenantID + "/v2.0",
			want:           withIssuer((longAuthority + "/" + testTenantID + "/v2.0")[:256]),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var opts []AuditEventOption
			if tt.expectedIssuer != "" {
				opts = append(opts, WithExpectedIssuer(tt.expectedIssuer))
			}
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c",
				identityWithClaims(tt.claims), testTarget, nil, opts...)

			assert.Equal(t, tt.want, event.Subjects)
		})
	}
}

// TestEntraObjectID_IssuerOnlyWithAnObjectID verifies the issuer returned with an
// object id is empty whenever the object id is.
func TestEntraObjectID_IssuerOnlyWithAnObjectID(t *testing.T) {
	t.Parallel()

	oid, issuer := entraObjectID(
		identityWithClaims(map[string]any{"oid": "oid-1", "tid": testTenantID}), testIssuer)
	assert.Empty(t, oid)
	assert.Empty(t, issuer)

	oid, issuer = entraObjectID(
		identityWithClaims(map[string]any{"oid": testOID, "tid": testTenantID}), testIssuer)
	assert.Equal(t, testOID, oid)
	assert.Equal(t, testIssuer, issuer)
}

// TestNewInteractionRequiredAuditEvent_OIDNeedsNoIssuer verifies an oid claim on
// the identity itself names the user whether or not an issuer is expected.
func TestNewInteractionRequiredAuditEvent_OIDNeedsNoIssuer(t *testing.T) {
	t.Parallel()

	event := NewInteractionRequiredAuditEvent(
		audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c",
		identityWithClaims(map[string]any{"oid": testOID}), testTarget, nil)

	assert.Equal(t, testOID, event.Subjects["user_id"])
}

// TestNewInteractionRequiredAuditEvent_OIDWinsOverUpstreamSubject verifies an
// identity that holds both claims is named by its oid.
func TestNewInteractionRequiredAuditEvent_OIDWinsOverUpstreamSubject(t *testing.T) {
	t.Parallel()

	const otherOID = "00000000-0000-0000-0000-0000000000c3"
	identity := identityWithClaims(map[string]any{
		"oid": testOID,
		claimnames.UpstreamSubjectKey: map[string]any{
			"iss": testIssuer, "claim": "oid", "value": otherOID,
		},
	})

	event := NewInteractionRequiredAuditEvent(
		audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil,
		WithExpectedIssuer(testIssuer))

	assert.Equal(t, map[string]string{"principal_kind": "user", "user_id": testOID}, event.Subjects)
}

// TestNewInteractionRequiredAuditEvent_UserIDMustBeAGUID verifies the event
// records an object id only when it is a GUID in its canonical form, and is
// still written, without a user_id, for any other value.
func TestNewInteractionRequiredAuditEvent_UserIDMustBeAGUID(t *testing.T) {
	t.Parallel()

	upstream := func(value string) map[string]any {
		return map[string]any{claimnames.UpstreamSubjectKey: map[string]any{
			"iss": testIssuer, "claim": "oid", "value": value,
		}}
	}
	tests := []struct {
		name       string
		claims     map[string]any
		wantUserID string
	}{
		{name: "canonical GUID", claims: map[string]any{"oid": testOID}, wantUserID: testOID},
		{name: "upper case GUID is recorded in lower case", claims: map[string]any{"oid": strings.ToUpper(testOID)}, wantUserID: testOID},
		{name: "upper case upstream_subject GUID is recorded in lower case", claims: upstream(strings.ToUpper(testOID)), wantUserID: testOID},
		{name: "not a GUID", claims: map[string]any{"oid": "oid-1"}},
		{name: "GUID without hyphens", claims: map[string]any{"oid": strings.ReplaceAll(testOID, "-", "")}},
		{name: "GUID in braces", claims: map[string]any{"oid": "{" + testOID + "}"}},
		{name: "GUID followed by a newline", claims: map[string]any{"oid": testOID[:35] + "\n"}},
		{name: "GUID with a line break inside", claims: map[string]any{"oid": testOID + "\n{\"type\":\"forged\"}"}},
		{name: "one megabyte value", claims: map[string]any{"oid": strings.Repeat("a", 1<<20)}},
		{name: "upstream_subject value that is not a GUID", claims: upstream("obj-1")},
		{name: "upstream_subject value of one megabyte", claims: upstream(strings.Repeat("a", 1<<20))},
		{name: "upstream_subject GUID", claims: upstream(testOID), wantUserID: testOID},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c",
				identityWithClaims(tt.claims), testTarget, nil, WithExpectedIssuer(testIssuer))

			assert.Equal(t, audit.OutcomeDenied, event.Outcome)
			assert.Equal(t, "user", event.Subjects["principal_kind"])
			assert.Equal(t, tt.wantUserID, event.Subjects["user_id"])
			if tt.wantUserID == "" {
				assert.NotContains(t, event.Subjects, "user_id")
			}
		})
	}
}

// TestNewInteractionRequiredAuditEvent_DisplayNameIsBounded verifies the
// recorded display name is cut to 256 characters, and kept whole up to it.
func TestNewInteractionRequiredAuditEvent_DisplayNameIsBounded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "short name", in: "Ada Lovelace", want: "Ada Lovelace"},
		{name: "exactly the limit", in: strings.Repeat("a", 256), want: strings.Repeat("a", 256)},
		{name: "over the limit", in: strings.Repeat("a", 257), want: strings.Repeat("a", 256)},
		{name: "one megabyte", in: strings.Repeat("a", 1<<20), want: strings.Repeat("a", 256)},
		{name: "multi-byte characters are cut on a character", in: strings.Repeat("é", 300), want: strings.Repeat("é", 256)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := identityWithClaims(map[string]any{"oid": testOID})
			identity.Name = tt.in
			event := NewInteractionRequiredAuditEvent(
				audit.EventSource{Type: audit.SourceTypeLocal, Value: "c"}, "c", identity, testTarget, nil)

			assert.Equal(t, tt.want, event.Subjects["user"])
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

// TestOpenAudit verifies the audit configuration decides whether the OBO event is
// written and where: not without a configuration or when its event filter leaves
// the event out, otherwise to the configured log file, which the closer
// releases, or to stdout, which it never closes.
func TestOpenAudit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		cfg         func(logFile string) *audit.Config
		wantEnabled bool
		wantCloser  bool
	}{
		{name: "no audit configuration", cfg: func(string) *audit.Config { return nil }},
		{name: "log file", cfg: func(f string) *audit.Config { return &audit.Config{LogFile: f} }, wantEnabled: true, wantCloser: true},
		{name: "stdout", cfg: func(string) *audit.Config { return &audit.Config{} }, wantEnabled: true},
		{
			name: "event type excluded",
			cfg: func(f string) *audit.Config {
				return &audit.Config{LogFile: f, ExcludeEventTypes: []string{AuditEventType}}
			},
		},
		{
			name: "other event types selected",
			cfg: func(f string) *audit.Config {
				return &audit.Config{LogFile: f, EventTypes: []string{audit.EventTypeMCPToolCall}}
			},
		},
		{
			name: "event type selected",
			cfg: func(f string) *audit.Config {
				return &audit.Config{LogFile: f, EventTypes: []string{AuditEventType}}
			},
			wantEnabled: true,
			wantCloser:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			logFile := filepath.Join(t.TempDir(), "audit.log")
			logger, closer, enabled, err := OpenAudit(tt.cfg(logFile))
			require.NoError(t, err)

			assert.Equal(t, tt.wantEnabled, enabled)
			assert.Equal(t, tt.wantEnabled, logger != nil)
			assert.Equal(t, tt.wantCloser, closer != nil, "a closer only for a log file")
			if !tt.wantCloser {
				_, statErr := os.Stat(logFile)
				assert.ErrorIs(t, statErr, os.ErrNotExist, "no log file is opened")
				return
			}
			logger.Log(t.Context(), coreaudit.LevelAudit, "obo event")
			data, readErr := os.ReadFile(logFile)
			require.NoError(t, readErr)
			assert.Contains(t, string(data), "obo event", "the event goes to the audit log file")
			require.NoError(t, closer.Close())
			assert.ErrorIs(t, audit.ReopenLogFile(logFile), audit.ErrLogFileNotOpen, "Close releases the log file")
		})
	}
}

// TestOpenAudit_Errors verifies an invalid audit configuration opens no log file,
// and a log file that cannot be opened is an error.
func TestOpenAudit_Errors(t *testing.T) {
	t.Parallel()

	t.Run("invalid configuration", func(t *testing.T) {
		t.Parallel()

		logFile := filepath.Join(t.TempDir(), "audit.log")
		_, closer, enabled, err := OpenAudit(&audit.Config{LogFile: logFile, EventTypes: []string{"not_an_event_type"}})

		require.Error(t, err)
		assert.Nil(t, closer)
		assert.False(t, enabled)
		_, statErr := os.Stat(logFile)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "no log file is created")
	})

	t.Run("log file that cannot be opened", func(t *testing.T) {
		t.Parallel()

		missing := filepath.Join(t.TempDir(), "no-such-dir", "audit.log")
		_, closer, enabled, err := OpenAudit(&audit.Config{LogFile: missing})

		require.Error(t, err)
		assert.Nil(t, closer)
		assert.False(t, enabled)
	})
}
