// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
)

// startAuditedServer starts a server with mockoidc as its upstream and an
// auth server auditor writing to a log file, and returns the server and the
// path of the log.
func startAuditedServer(t *testing.T) (*testServerWithUpstream, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "audit.log")
	auditor, err := audit.NewAuthServerAuditor(&audit.Config{LogFile: logFile})
	require.NoError(t, err)
	// Registered first, so it runs after the server's cleanup closes it.
	t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
	return setupTestServerWithMockOIDC(t, startMockOIDC(t), withAuditor(auditor)), logFile
}

// loginTokens logs in through the mock upstream, exchanges the code for
// testAudience and returns the access and refresh tokens.
func loginTokens(t *testing.T, ts *testServerWithUpstream) (accessToken, refreshToken string) {
	t.Helper()
	verifier := servercrypto.GeneratePKCEVerifier()
	code, _ := completeAuthorizationFlow(t, ts.Server.URL, authorizationParams{
		ClientID:     testClientID,
		RedirectURI:  testRedirectURI,
		State:        "audit-state",
		Challenge:    servercrypto.ComputePKCEChallenge(verifier),
		Scope:        "openid profile offline_access",
		ResponseType: "code",
	})
	tokens := exchangeCodeForTokens(t, ts.Server.URL, code, verifier, testAudience)
	accessToken, _ = tokens["access_token"].(string)
	refreshToken, _ = tokens["refresh_token"].(string)
	require.NotEmpty(t, accessToken)
	require.NotEmpty(t, refreshToken)
	return accessToken, refreshToken
}

// readAuditLog decodes every event in the audit log at path.
func readAuditLog(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "audit line is not JSON: %s", line)
		events = append(events, event)
	}
	return events
}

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

// unverifiedClaims decodes the claims of a JWT without verifying it.
func unverifiedClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

// assertTokenEvent asserts that event records the issue of accessToken to
// the test client with outcome success.
func assertTokenEvent(t *testing.T, event map[string]any, accessToken string) {
	t.Helper()
	claims := unverifiedClaims(t, accessToken)
	assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
	assert.Equal(t, audit.ComponentAuthServer, event["component"])
	assert.Equal(t, map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
		coreaudit.SubjectKeyUserID:        claims["sub"],
		coreaudit.SubjectKeyIssuer:        testIssuer,
		coreaudit.SubjectKeyClientID:      testClientID,
	}, event["subjects"])
	target, ok := event["target"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "access_token", target["type"])
	assert.Equal(t, claims["jti"], target["id"], "the event names the issued token by its jti")
	assert.Equal(t, testAudience, target["audience"])

	metadata, ok := event["metadata"].(map[string]any)
	require.True(t, ok)
	extra, ok := metadata["extra"].(map[string]any)
	require.True(t, ok)
	requestID, _ := extra[audit.MetadataExtraKeyRequestID].(string)
	_, err := uuid.Parse(requestID)
	assert.NoError(t, err, "the event carries the request id the server minted")
}

func TestAuthServerAudit_CodeExchange(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t)

	accessToken, _ := loginTokens(t, ts)

	events := readAuditLog(t, logFile)
	require.Len(t, events, 1, "one event for the one token request")
	require.Equal(t, audit.EventTypeAuthServerTokenIssue, events[0]["type"])
	assertTokenEvent(t, events[0], accessToken)
}

func TestAuthServerAudit_Refresh(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t)
	_, refreshToken := loginTokens(t, ts)

	resp := makeTokenRequest(t, ts.Server.URL, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testClientID},
	})
	defer resp.Body.Close()
	body := parseTokenResponse(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	refreshed, _ := body["access_token"].(string)

	events := readAuditLog(t, logFile)
	issued := eventsOfType(events, audit.EventTypeAuthServerTokenIssue)
	refreshes := eventsOfType(events, audit.EventTypeAuthServerTokenRefresh)
	require.Len(t, issued, 1)
	require.Len(t, refreshes, 1)
	assertTokenEvent(t, refreshes[0], refreshed)
	assert.Equal(t, issued[0]["subjects"], refreshes[0]["subjects"], "the refresh names the same actor")
	assert.NotEqual(t, issued[0]["target"].(map[string]any)["id"], refreshes[0]["target"].(map[string]any)["id"])
}
