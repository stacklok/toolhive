// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// startAuditedServer starts a server with mockoidc as its upstream and an
// auth server auditor writing to a log file, and returns the server and the
// path of the log.
func startAuditedServer(t *testing.T, opts ...testServerOption) (*testServerWithUpstream, string) {
	t.Helper()
	return startAuditedServerOn(t, startMockOIDC(t), opts...)
}

// startAuditedServerOn is startAuditedServer with m as the upstream and opts
// forwarded to the server setup.
func startAuditedServerOn(
	t *testing.T, m *mockoidc.MockOIDC, opts ...testServerOption,
) (*testServerWithUpstream, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "audit.log")
	auditor, err := audit.NewAuthServerAuditor(&audit.Config{LogFile: logFile})
	require.NoError(t, err)
	// Registered first, so it runs after the server's cleanup closes it.
	t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
	return setupTestServerWithMockOIDC(t, m, append([]testServerOption{withAuditor(auditor)}, opts...)...), logFile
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

	events := eventsOfType(readAuditLog(t, logFile), audit.EventTypeAuthServerTokenIssue)
	require.Len(t, events, 1, "one token event for the one token request")
	assertTokenEvent(t, events[0], accessToken)
}

// TestAuthServerAudit_Login pins the login events of two browser logins of
// the same upstream identity on a fresh store: only the first creates a user,
// each writes one upstream login and one authorization code event, and every
// one of them names the user the issued token's sub names.
func TestAuthServerAudit_Login(t *testing.T) {
	t.Parallel()
	m := startMockOIDC(t)
	ts, logFile := startAuditedServerOn(t, m)

	firstToken, _ := loginTokens(t, ts)
	firstEvents := readAuditLog(t, logFile)
	// mockoidc serves each queued user once; sign the same identity in again.
	m.QueueUser(&mockoidc.MockUser{Subject: "mock-user-sub-123", Email: "testuser@example.com"})
	secondToken, _ := loginTokens(t, ts)
	allEvents := readAuditLog(t, logFile)
	secondEvents := allEvents[len(firstEvents):]

	sub := unverifiedClaims(t, firstToken)["sub"]
	require.NotEmpty(t, sub)
	assert.Equal(t, sub, unverifiedClaims(t, secondToken)["sub"], "both logins sign in the same user")

	assert.Len(t, eventsOfType(firstEvents, audit.EventTypeAuthServerUserCreate), 1,
		"the first login of a new upstream identity creates one user")
	assert.Empty(t, eventsOfType(secondEvents, audit.EventTypeAuthServerUserCreate),
		"a second login of the same identity creates none")

	for name, events := range map[string][]map[string]any{"first": firstEvents, "second": secondEvents} {
		logins := eventsOfType(events, audit.EventTypeAuthServerUpstreamLoginComplete)
		codes := eventsOfType(events, audit.EventTypeAuthServerAuthCodeIssue)
		require.Len(t, logins, 1, "%s login", name)
		require.Len(t, codes, 1, "%s login", name)
		for _, event := range append(logins, codes...) {
			assert.Equal(t, audit.OutcomeSuccess, event["outcome"], "%s login", name)
			subjects, ok := event["subjects"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, sub, subjects[coreaudit.SubjectKeyUserID],
				"%s login: the event names the user the token is issued to", name)
			assert.Equal(t, testIssuer, subjects[coreaudit.SubjectKeyIssuer])
		}
	}
	for _, event := range eventsOfType(allEvents, audit.EventTypeAuthServerUserCreate) {
		subjects, ok := event["subjects"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, sub, subjects[coreaudit.SubjectKeyUserID])
	}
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

// TestAuthServerAudit_DeviceFlow drives the device authorization grant end to
// end and pins its events: the user's approval, then the token issued for the
// device_code grant, both naming the same user, and no refusal for the polls
// that ask the device to keep waiting.
func TestAuthServerAudit_DeviceFlow(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t,
		withExtraClient(deviceFlowClient()), withDeviceFlowEnabled(), withDeviceCodeInterval())

	accessToken := deviceFlowAccessToken(t, ts.Server.URL)

	events := readAuditLog(t, logFile)
	approvals := eventsOfType(events, audit.EventTypeAuthServerDeviceAuthorizationApprove)
	issued := eventsOfType(events, audit.EventTypeAuthServerTokenIssue)
	require.Len(t, approvals, 1)
	require.Len(t, issued, 1, "one token event, and none for the polls before the approval")
	approval, issue := approvals[0], issued[0]

	assert.Equal(t, audit.OutcomeSuccess, approval["outcome"])
	assert.Equal(t, audit.OutcomeSuccess, issue["outcome"])
	issueTarget, ok := issue["target"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "urn:ietf:params:oauth:grant-type:device_code", issueTarget["grant_type"])

	sub := unverifiedClaims(t, accessToken)["sub"]
	require.NotEmpty(t, sub)
	for _, event := range []map[string]any{approval, issue} {
		subjects, ok := event["subjects"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, sub, subjects[coreaudit.SubjectKeyUserID], "both events name the user the token is issued to")
		assert.Equal(t, testDeviceFlowClientID, subjects[coreaudit.SubjectKeyClientID])
	}
	approvedAt := slices.IndexFunc(events, func(e map[string]any) bool { return e["audit_id"] == approval["audit_id"] })
	issuedAt := slices.IndexFunc(events, func(e map[string]any) bool { return e["audit_id"] == issue["audit_id"] })
	assert.Less(t, approvedAt, issuedAt, "the approval is written before the token is issued")
}

// TestAuthServerAudit_DevicePolls pins, through a server built by New, that a
// poll answered authorization_pending writes no event and that the poll after
// the approval writes exactly one token event. slow_down, which needs a poll
// sooner than the interval, is pinned without wall-clock timing by
// TestTokenHandler_Audit_DevicePolls in package handlers.
func TestAuthServerAudit_DevicePolls(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t,
		withExtraClient(deviceFlowClient()), withDeviceFlowEnabled(), withDeviceCodeInterval())

	resp, body := postDeviceAuthorization(t, ts.Server.URL, url.Values{
		"client_id": {testDeviceFlowClientID}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	deviceCode, ok := body["device_code"].(string)
	require.True(t, ok)
	userCode, ok := body["user_code"].(string)
	require.True(t, ok)
	pollParams := url.Values{
		"grant_type": {oauthproto.GrantTypeDeviceCode}, "device_code": {deviceCode}, "client_id": {testDeviceFlowClientID},
	}
	poll := func() (int, map[string]any) {
		resp := makeTokenRequest(t, ts.Server.URL, pollParams)
		defer resp.Body.Close()
		return resp.StatusCode, parseTokenResponse(t, resp)
	}
	before := len(readAuditLog(t, logFile))

	status, answer := poll()
	require.Equal(t, http.StatusBadRequest, status, answer)
	require.Equal(t, "authorization_pending", answer["error"], "the poll before the approval")

	afterPoll := readAuditLog(t, logFile)
	assert.Empty(t, eventsOfType(afterPoll, audit.EventTypeAuthServerTokenIssue),
		"no token event for authorization_pending")
	assert.Len(t, afterPoll, before, "a poll that asks the device to wait writes no event at all")

	completeDeviceVerification(t, ts.Server.URL, userCode)
	// The interval is one millisecond; retry the rare poll that still lands
	// inside it.
	for range 5 {
		if status, answer = poll(); answer["error"] != "slow_down" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.Equal(t, http.StatusOK, status, answer)
	accessToken, _ := answer["access_token"].(string)
	require.NotEmpty(t, accessToken)

	events := readAuditLog(t, logFile)
	issued := eventsOfType(events, audit.EventTypeAuthServerTokenIssue)
	require.Len(t, issued, 1, "one token event, for the poll after the approval")
	assert.Equal(t, audit.OutcomeSuccess, issued[0]["outcome"])
	target, ok := issued[0]["target"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, unverifiedClaims(t, accessToken)["jti"], target["id"])
	assert.Equal(t, oauthproto.GrantTypeDeviceCode, target["grant_type"])
}

// TestAuthServerAudit_UpstreamRefresh drives refresh grants through a server
// built by New with Config.Auditor set, and pins that the refresher and the
// refresh guard New wires write through it: a refresh grant over an expired
// upstream row writes one upstream token refresh event, and one over an
// expired row without a refresh token writes one grant revocation.
func TestAuthServerAudit_UpstreamRefresh(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// dropRefreshToken removes the upstream refresh token, so the guard
		// finds the credential dead and revokes the grant.
		dropRefreshToken bool
		wantStatus       int
		wantType         string
		wantTargetType   string
	}{
		{
			name:           "expired upstream row is refreshed",
			wantStatus:     http.StatusOK,
			wantType:       audit.EventTypeAuthServerUpstreamTokenRefresh,
			wantTargetType: "upstream_session",
		},
		{
			name:             "expired upstream row without a refresh token is revoked",
			dropRefreshToken: true,
			wantStatus:       http.StatusBadRequest,
			wantType:         audit.EventTypeAuthServerGrantRevoke,
			wantTargetType:   "grant",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ts, logFile := startAuditedServer(t)
			accessToken, refreshToken := loginTokens(t, ts)
			tsid := extractTSID(t, accessToken, ts.PrivateKey.Public())
			row := storedUpstreamRow(t, ts, tsid)
			require.NotEmpty(t, row.UserID, "the login stores the row with its user")
			row.ExpiresAt = time.Now().Add(-time.Minute)
			if tt.dropRefreshToken {
				row.RefreshToken = ""
			}
			require.NoError(t, ts.storage.StoreUpstreamTokens(context.Background(), tsid, "default", row))

			resp := makeTokenRequest(t, ts.Server.URL, url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {testClientID},
			})
			defer resp.Body.Close()
			body := parseTokenResponse(t, resp)
			require.Equal(t, tt.wantStatus, resp.StatusCode, body)

			events := readAuditLog(t, logFile)
			got := eventsOfType(events, tt.wantType)
			require.Len(t, got, 1, "one %s event", tt.wantType)
			assert.Equal(t, audit.OutcomeSuccess, got[0]["outcome"])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				coreaudit.SubjectKeyUserID:        unverifiedClaims(t, accessToken)["sub"],
				coreaudit.SubjectKeyIssuer:        testIssuer,
				coreaudit.SubjectKeyClientID:      testClientID,
			}, got[0]["subjects"], "the actor names Config.Issuer")
			target, ok := got[0]["target"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantTargetType, target["type"])
			assert.Equal(t, "default", target["upstream_provider"])
			if tt.wantType == audit.EventTypeAuthServerUpstreamTokenRefresh {
				assert.Equal(t, tsid, target["id"])
				assert.Empty(t, eventsOfType(events, audit.EventTypeAuthServerGrantRevoke))
			} else {
				assert.Empty(t, eventsOfType(events, audit.EventTypeAuthServerUpstreamTokenRefresh),
					"no refresh reaches the IdP without a refresh token")
			}
		})
	}
}

// TestAuthServerAudit_JWTBearer pins the issue event of a plain jwt-bearer
// grant: the actor is the user the issued token's sub names, and the
// assertion is never recorded.
func TestAuthServerAudit_JWTBearer(t *testing.T) {
	t.Parallel()

	const publicClientID = "audit-jwt-bearer-public-client"
	publicClient, err := registration.New(registration.Config{
		ID:                      publicClientID,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
		GrantTypes:              []string{oauthproto.GrantTypeJWTBearer},
		Scopes:                  registration.DefaultScopes,
		Audience:                []string{testAudience},
	})
	require.NoError(t, err)

	tests := []struct {
		name string
		// clientID and clientSecret are sent with the assertion, when set.
		clientID, clientSecret string
		// wantClientID is the client the event names, or empty for none.
		wantClientID string
	}{
		{name: "credential-free assertion names no client"},
		{
			name:     "assertion with client credentials names the authenticated client",
			clientID: idJAGClientID, clientSecret: idJAGClientSecret, wantClientID: idJAGClientID,
		},
		{
			// A public client_id proves nothing: the provider looks the client
			// up without a secret, so the event must not attribute the grant
			// to it.
			name:     "public client_id without a secret names no client",
			clientID: publicClientID,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logFile := filepath.Join(t.TempDir(), "audit.log")
			auditor, err := audit.NewAuthServerAuditor(&audit.Config{LogFile: logFile})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
			ts, signAssertion := setupJWTBearerGrantTestServer(t, withAuditor(auditor), withExtraClient(publicClient))
			now := time.Now()
			assertion := signAssertion("external-subject", now, now.Add(2*time.Minute), fmt.Sprintf("audit-assertion-%d", i))

			form := url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {assertion},
				"resource":   {testAudience},
			}
			if tt.clientID != "" {
				form.Set("client_id", tt.clientID)
			}
			if tt.clientSecret != "" {
				form.Set("client_secret", tt.clientSecret)
			}
			resp := makeTokenRequest(t, ts.Server.URL, form)
			defer resp.Body.Close()
			body := parseTokenResponse(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, body)
			accessToken, _ := body["access_token"].(string)
			claims := unverifiedClaims(t, accessToken)
			// The issued token still names the server-minted client, whichever
			// client authenticated; the event must not take its client from it.
			tokenClientID, _ := claims["client_id"].(string)
			require.True(t, strings.HasPrefix(tokenClientID, "synthetic:"), tokenClientID)

			events := eventsOfType(readAuditLog(t, logFile), audit.EventTypeAuthServerTokenIssue)
			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
			wantSubjects := map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
				coreaudit.SubjectKeyUserID:        claims["sub"],
				coreaudit.SubjectKeyIssuer:        testIssuer,
			}
			if tt.wantClientID != "" {
				wantSubjects[coreaudit.SubjectKeyClientID] = tt.wantClientID
			}
			assert.Equal(t, wantSubjects, event["subjects"])
			target, ok := event["target"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, claims["jti"], target["id"])
			assert.Equal(t, "urn:ietf:params:oauth:grant-type:jwt-bearer", target["grant_type"])

			raw, err := os.ReadFile(logFile)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), assertion)
			assert.NotContains(t, string(raw), strings.Split(assertion, ".")[1])
			assert.NotContains(t, string(raw), tokenClientID, "the event never names the minted client")
			if tt.clientSecret != "" {
				assert.NotContains(t, string(raw), tt.clientSecret)
			}
		})
	}
}

// registerPublicClient registers a public client with testRedirectURI through
// /oauth/register on serverURL and returns its client id.
func registerPublicClient(t *testing.T, serverURL string) string {
	t.Helper()
	body, err := json.Marshal(oauthproto.DynamicClientRegistrationRequest{
		RedirectURIs: []string{testRedirectURI},
		ClientName:   "Audit Test App",
		Scopes:       oauthproto.ScopeList{"openid", "profile", "offline_access"},
	})
	require.NoError(t, err)
	resp, err := http.Post(serverURL+"/oauth/register", "application/json", strings.NewReader(string(body)))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var registered oauthproto.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))
	require.NotEmpty(t, registered.ClientID)
	return registered.ClientID
}

// eventMap returns event[key] as a JSON object.
func eventMap(t *testing.T, event map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := event[key].(map[string]any)
	require.True(t, ok, "event has no %s object", key)
	return value
}

// TestAuthServerAudit_Register registers a public client through a server
// built by New and logs in with it: the registration writes one anonymous
// success on an open endpoint naming the issued client id, and that client id
// is the one the later token event names.
func TestAuthServerAudit_Register(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t)

	clientID := registerPublicClient(t, ts.Server.URL)
	verifier := servercrypto.GeneratePKCEVerifier()
	code, _ := completeAuthorizationFlow(t, ts.Server.URL, authorizationParams{
		ClientID:     clientID,
		RedirectURI:  testRedirectURI,
		State:        "register-state",
		Challenge:    servercrypto.ComputePKCEChallenge(verifier),
		Scope:        "openid profile",
		ResponseType: "code",
	})
	tokens := exchangeCodeForTokensAs(t, ts.Server.URL, clientID, code, verifier, testAudience)
	require.NotEmpty(t, tokens["access_token"])

	events := readAuditLog(t, logFile)
	registrations := eventsOfType(events, audit.EventTypeAuthServerClientRegister)
	require.Len(t, registrations, 1)
	registration := registrations[0]
	assert.Equal(t, audit.OutcomeSuccess, registration["outcome"])
	assert.Equal(t, map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)},
		registration["subjects"])
	target := eventMap(t, registration, "target")
	assert.Equal(t, "client", target["type"])
	assert.Equal(t, clientID, target["id"], "the event names the issued client id")
	assert.Equal(t, "Audit Test App", target["client_name"])
	assert.Equal(t, "none", target["token_endpoint_auth_method"])
	extra := eventMap(t, eventMap(t, registration, "metadata"), "extra")
	assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])

	authorizations := eventsOfType(events, audit.EventTypeAuthServerAuthorizationRequest)
	require.Len(t, authorizations, 1)
	assert.Equal(t, audit.OutcomeSuccess, authorizations[0]["outcome"])
	assert.Equal(t, clientID, eventMap(t, authorizations[0], "subjects")[coreaudit.SubjectKeyClientID])
	issued := eventsOfType(events, audit.EventTypeAuthServerTokenIssue)
	require.Len(t, issued, 1)
	assert.Equal(t, clientID, eventMap(t, issued[0], "subjects")[coreaudit.SubjectKeyClientID],
		"the registered client id is the one the token event names")
}

// TestAuthServerAudit_AuthorizeSuccess logs in through a server built by New
// and checks that the authorize and consent events are anonymous successes on
// an open endpoint that name the authorization by the session id the issued
// token carries as its tsid claim.
func TestAuthServerAudit_AuthorizeSuccess(t *testing.T) {
	t.Parallel()
	ts, logFile := startAuditedServer(t)

	accessToken, _ := loginTokens(t, ts)
	tsid, _ := unverifiedClaims(t, accessToken)["tsid"].(string)
	require.NotEmpty(t, tsid)

	events := readAuditLog(t, logFile)
	authorizations := eventsOfType(events, audit.EventTypeAuthServerAuthorizationRequest)
	consents := eventsOfType(events, audit.EventTypeAuthServerConsentDecide)
	require.Len(t, authorizations, 1)
	require.Len(t, consents, 1)
	for _, event := range []map[string]any{authorizations[0], consents[0]} {
		assert.Equal(t, audit.OutcomeSuccess, event["outcome"], "%s", event["type"])
		assert.Equal(t, map[string]any{
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
			coreaudit.SubjectKeyClientID:      testClientID,
		}, event["subjects"], "%s", event["type"])
		target := eventMap(t, event, "target")
		assert.Equal(t, "pending_authorization", target["type"], "%s", event["type"])
		assert.Equal(t, tsid, target["id"], "%s names the session the issued token carries", event["type"])
		assert.Equal(t, "false", target["connect"])
		extra := eventMap(t, eventMap(t, event, "metadata"), "extra")
		assert.Equal(t, true, extra[coreaudit.MetadataExtraKeyOpenEndpoint])
	}
	issued := eventsOfType(events, audit.EventTypeAuthServerTokenIssue)
	require.Len(t, issued, 1)
	assert.Equal(t, tsid, eventMap(t, issued[0], "target")["tsid"],
		"the token event's tsid joins it to the authorization")
}
