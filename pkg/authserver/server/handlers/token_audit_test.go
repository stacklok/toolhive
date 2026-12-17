// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/audit/audittest"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/deviceflow"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

const (
	auditTestResource  = "https://api.example.com"
	auditTestRequestID = "audit-test-request-id"
	// auditTestCIMDClientID is a client id in the URL form CIMD clients use,
	// which HTTP Basic credentials carry encoded.
	auditTestCIMDClientID = "https://client.example.com/metadata"
	auditTestRemoteIP     = "192.0.2.1"
)

// auditLog is a concurrency-safe audit log: the refusal limiter writes its
// summaries from its own goroutine.
type auditLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *auditLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *auditLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// events decodes the audit lines written so far.
func (l *auditLog) events(t *testing.T) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.String()), "\n") {
		if line == "" {
			continue
		}
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "audit line is not JSON: %s", line)
		events = append(events, event)
	}
	return events
}

// tokenEvents decodes the token endpoint's audit lines written so far,
// leaving out the login events of the authorization flows the tests run
// first.
func (l *auditLog) tokenEvents(t *testing.T) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, event := range l.events(t) {
		if eventType, _ := event["type"].(string); strings.HasPrefix(eventType, "auth_server.token.") {
			events = append(events, event)
		}
	}
	return events
}

// withTestAuditor gives handler an auth server auditor for cfg that writes to
// the returned log through slog handler wrap, closed when the test ends.
func withTestAuditor(t *testing.T, handler *Handler, cfg *audit.Config) *auditLog {
	t.Helper()
	log := &auditLog{}
	logger := slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(log))(slog.DiscardHandler))
	auditor, err := audit.NewAuthServerAuditor(cfg, audit.WithLogger(logger))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
	WithAuditor(auditor)(handler)
	return log
}

// auditedHandlerTestSetup returns a handler with an auditor writing to the
// returned log.
func auditedHandlerTestSetup(t *testing.T, opts ...baseTestSetupOption) (*Handler, *testStorageState, *auditLog) {
	t.Helper()
	handler, storState, _ := handlerTestSetup(t, opts...)
	return handler, storState, withTestAuditor(t, handler, &audit.Config{})
}

// postToken sends form to the token endpoint of handler, with the request id
// auditTestRequestID on the request context, and returns the response. Each
// edit changes the request before it is sent.
func postToken(handler *Handler, form url.Values, edits ...func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
	for _, edit := range edits {
		edit(req)
	}
	rec := httptest.NewRecorder()
	handler.TokenHandler(rec, req)
	return rec
}

// withBasicAuth sets HTTP Basic credentials naming user, which the caller
// encodes, with a fixed password.
func withBasicAuth(user string) func(*http.Request) {
	return func(req *http.Request) { req.SetBasicAuth(user, "client-password") }
}

func codeExchangeForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testAuthClientID},
		"redirect_uri": {testAuthRedirectURI}, "code": {code}, "code_verifier": {verifier},
	}
}

func refreshForm(refreshToken string, resource ...string) url.Values {
	form := url.Values{
		"grant_type": {"refresh_token"}, "client_id": {testAuthClientID}, "refresh_token": {refreshToken},
	}
	if len(resource) > 0 {
		form["resource"] = resource
	}
	return form
}

// tokenResponse is the part of a token response the tests read.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// issueTokens runs a login and a code exchange for auditTestResource on
// handler, and returns the code, the tokens and the exchange response.
func issueTokens(t *testing.T, handler *Handler, storState *testStorageState) (string, tokenResponse) {
	t.Helper()
	code := simulateAuthorizeFlow(t, handler, storState, auditTestResource)
	rec := postToken(handler, codeExchangeForm(code, testPKCEVerifier))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tokens tokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokens))
	require.NotEmpty(t, tokens.AccessToken)
	require.NotEmpty(t, tokens.RefreshToken)
	return code, tokens
}

// accessTokenClaims decodes the claims of a JWT access token without
// verifying it: the handler under test signed it.
func accessTokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

func eventObject(t *testing.T, event map[string]any, key string) map[string]any {
	t.Helper()
	m, ok := event[key].(map[string]any)
	require.True(t, ok, "event has no %s object: %v", key, event)
	return m
}

func eventExtra(t *testing.T, event map[string]any) map[string]any {
	t.Helper()
	return eventObject(t, eventObject(t, event, "metadata"), "extra")
}

func TestTokenHandler_NoAuditor_WritesNothing(t *testing.T) {
	t.Parallel()
	handler, storState, _ := handlerTestSetup(t)
	require.Nil(t, handler.auditor, "a handler built without WithAuditor has no auditor")

	_, tokens := issueTokens(t, handler, storState)
	rec := postToken(handler, refreshForm(tokens.RefreshToken))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Without an auditor the handler leaves the provider to generate the jti while
	// signing, and stores sessions without one.
	assert.NotEmpty(t, accessTokenClaims(t, tokens.AccessToken)["jti"])
	for _, stored := range storState.refreshSessions {
		sess, ok := stored.GetSession().(*session.Session)
		require.True(t, ok)
		assert.Empty(t, sess.JWTClaims.JTI)
	}
}

// TestAccessTokenID pins that the issue event reads the jti from the issued
// token, and that a token it cannot read yields no id rather than no event.
func TestAccessTokenID(t *testing.T) {
	t.Parallel()
	unsigned := func(claims string) string {
		enc := base64.RawURLEncoding.EncodeToString
		return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + ".c2ln"
	}
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{name: "jti claim", token: unsigned(`{"jti":"token-id","sub":"user"}`), want: "token-id"},
		{name: "no jti claim", token: unsigned(`{"sub":"user"}`)},
		{name: "jti is not a string", token: unsigned(`{"jti":42}`)},
		{name: "not a JWT", token: "opaque-token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			response := oauth2.NewAccessResponse()
			response.SetAccessToken(tt.token)
			claims := issuedTokenClaims(context.Background(), response)
			assert.Equal(t, tt.want, accessTokenID(context.Background(), claims))
		})
	}
}

func TestTokenHandler_Audit_Success(t *testing.T) {
	t.Parallel()
	handler, storState, log := auditedHandlerTestSetup(t)

	_, tokens := issueTokens(t, handler, storState)
	rec := postToken(handler, refreshForm(tokens.RefreshToken))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var refreshed tokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refreshed))

	events := log.tokenEvents(t)
	require.Len(t, events, 2, "one event per token request")
	for i, tc := range []struct {
		eventType string
		grantType string
		token     string
	}{
		{audit.EventTypeAuthServerTokenIssue, "authorization_code", tokens.AccessToken},
		{audit.EventTypeAuthServerTokenRefresh, "refresh_token", refreshed.AccessToken},
	} {
		event := events[i]
		claims := accessTokenClaims(t, tc.token)
		assert.Equal(t, tc.eventType, event["type"])
		assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
		assert.Equal(t, audit.ComponentAuthServer, event["component"])
		assert.Equal(t, map[string]any{
			coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
			coreaudit.SubjectKeyUserID:        claims["sub"],
			coreaudit.SubjectKeyIssuer:        testAuthIssuer,
			coreaudit.SubjectKeyClientID:      testAuthClientID,
		}, event["subjects"])
		target := eventObject(t, event, "target")
		assert.Equal(t, "access_token", target["type"])
		assert.Equal(t, claims["jti"], target["id"], "the target is the issued token")
		assert.Equal(t, tc.grantType, target["grant_type"])
		assert.Equal(t, "openid offline_access", target["scope"])
		assert.Equal(t, auditTestResource, target["audience"])
		assert.Equal(t, claims["tsid"], target["tsid"])
		assert.NotContains(t, target, "upstream_issuer", "the session records no verified upstream")
	}
	assert.NotEqual(t, events[0]["target"].(map[string]any)["id"], events[1]["target"].(map[string]any)["id"],
		"each token gets its own jti")
	// The jti is read from the token, so the stored sessions carry none.
	for _, stored := range storState.refreshSessions {
		sess, ok := stored.GetSession().(*session.Session)
		require.True(t, ok)
		assert.Empty(t, sess.JWTClaims.JTI)
	}
	audittest.NewChecker().AssertConforms(t, []byte(log.String()))
}

func TestTokenHandler_Audit_OtherGrantsSilent(t *testing.T) {
	t.Parallel()

	for _, grantType := range []string{"password", "authorization_code refresh_token"} {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			handler, _, log := auditedHandlerTestSetup(t)
			rec := postToken(handler, url.Values{"grant_type": {grantType}, "client_id": {testAuthClientID}})
			require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest)
			assert.Empty(t, log.String(), "a grant this server does not serve writes no event")
		})
	}
}

// TestTokenHandler_Audit_ClientCredentials pins the issue event of a
// client_credentials grant: the client acts as a service account.
func TestTokenHandler_Audit_ClientCredentials(t *testing.T) {
	t.Parallel()
	_, oauth2Config, stor, storState := baseTestSetup(t)
	jwtStrategy, err := server.NewSigner(oauth2Config.SigningKey).AccessTokenStrategy(oauth2Config.Config, false)
	require.NoError(t, err)
	provider := compose.Compose(oauth2Config.Config, stor,
		&compose.CommonStrategy{CoreStrategy: jwtStrategy}, compose.OAuth2ClientCredentialsGrantFactory)
	const clientID, clientSecret = "machine-client", "machine-secret"
	hashed, err := oauth2.NewBCryptClientSecretPlain(clientSecret, bcrypt.MinCost)
	require.NoError(t, err)
	storState.clients[clientID] = &oauth2.DefaultClient{
		ID: clientID, ClientSecret: hashed, GrantTypes: []string{"client_credentials"},
		Scopes: []string{"read"}, Audience: []string{auditTestResource},
	}
	handler, err := NewHandler(provider, oauth2Config, stor, nil)
	require.NoError(t, err)
	log := withTestAuditor(t, handler, &audit.Config{})

	rec := postToken(handler, url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}},
		func(req *http.Request) { req.SetBasicAuth(clientID, clientSecret) })

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tokens tokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokens))
	events := log.events(t)
	require.Len(t, events, 1)
	event := events[0]
	assert.Equal(t, audit.EventTypeAuthServerTokenIssue, event["type"])
	assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
	assert.Equal(t, map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindServiceAccount),
		coreaudit.SubjectKeyUserID:        clientID,
	}, eventObject(t, event, "subjects"))
	target := eventObject(t, event, "target")
	assert.Equal(t, accessTokenClaims(t, tokens.AccessToken)["jti"], target["id"])
	assert.Equal(t, "client_credentials", target["grant_type"])
	audittest.NewChecker(audittest.WithSecrets(clientSecret, tokens.AccessToken)).AssertConforms(t, []byte(log.String()))
}

// unsignedAssertion returns a compact JWS whose protected header carries typ
// and whose signature is not valid.
func unsignedAssertion(typ string) string {
	return unsignedAssertionWithAlg("RS256", typ)
}

// unsignedAssertionWithAlg is unsignedAssertion with alg in its header.
func unsignedAssertionWithAlg(alg, typ string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"`+alg+`","typ":"`+typ+`"}`)) + "." +
		enc([]byte(`{"iss":"https://idp.example.com","sub":"agent","aud":"x"}`)) + ".c2lnbmF0dXJl"
}

// TestTokenHandler_Audit_DelegatedSkipped pins the dispatch guard: requests
// the exchange-grant and ID-JAG events own write no token event here, while a
// plain request of the same grant does.
func TestTokenHandler_Audit_DelegatedSkipped(t *testing.T) {
	t.Parallel()

	tokenExchange := func(edit func(url.Values)) url.Values {
		form := url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"client_id":          {testAuthClientID},
			"subject_token":      {"subject-token-value"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		}
		edit(form)
		return form
	}
	tests := []struct {
		name      string
		form      url.Values
		wantEvent string
	}{
		{
			name: "ID-JAG redemption",
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {unsignedAssertion("oauth-id-jag+jwt")},
			},
		},
		{
			// The ID-JAG handler claims only the exact spelling, so the plain
			// JWT-bearer handler refuses this one, and the refusal is audited.
			name: "variant spelling of the ID-JAG type is audited",
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {unsignedAssertion("Application/oauth-id-jag+jwt")},
			},
			wantEvent: audit.EventTypeAuthServerTokenIssue,
		},
		{
			// The router refuses to parse an unsigned JWS, so the plain
			// JWT-bearer handler refuses it, and the refusal is audited.
			name: "ID-JAG type with alg none is audited",
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {unsignedAssertionWithAlg("none", "oauth-id-jag+jwt")},
			},
			wantEvent: audit.EventTypeAuthServerTokenIssue,
		},
		{
			name: "ID-JAG type without a signature segment is audited",
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {strings.Join(strings.Split(unsignedAssertion("oauth-id-jag+jwt"), ".")[:2], ".")},
			},
			wantEvent: audit.EventTypeAuthServerTokenIssue,
		},
		{
			name: "ID-JAG issuance from a refresh token",
			form: tokenExchange(func(f url.Values) {
				f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
				f.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id-jag")
			}),
		},
		{
			// The router sends this to the RFC 8693 handler, which refuses
			// the requested type, so the refusal is audited.
			name: "ID-JAG asked for with an access token subject is audited",
			form: tokenExchange(func(f url.Values) {
				f.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id-jag")
			}),
			wantEvent: audit.EventTypeAuthServerTokenExchange,
		},
		{
			name: "exchange grant issuance",
			form: tokenExchange(func(f url.Values) {
				f.Set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
				f.Set("authorization_details", `[{"type":"https://toolhive.dev/exchange_grant"}]`)
			}),
		},
		{
			name: "exchange grant redemption",
			form: tokenExchange(func(f url.Values) {
				f.Set("subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
			}),
		},
		{
			name: "plain jwt-bearer is audited",
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {unsignedAssertion("JWT")},
			},
			wantEvent: audit.EventTypeAuthServerTokenIssue,
		},
		{
			name:      "plain token exchange is audited",
			form:      tokenExchange(func(url.Values) {}),
			wantEvent: audit.EventTypeAuthServerTokenExchange,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, _, log := auditedHandlerTestSetup(t)
			rec := postToken(handler, tt.form)
			require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest, "this test server serves none of these")

			events := log.events(t)
			if tt.wantEvent == "" {
				assert.Empty(t, events, "no auth_server.token.* event for a request #7375 and #7187 own")
				return
			}
			require.Len(t, events, 1)
			assert.Equal(t, tt.wantEvent, events[0]["type"])
			assert.Equal(t, audit.OutcomeDenied, events[0]["outcome"])
		})
	}
}

// TestTokenHandler_Audit_RefusalPathNoSecrets scans the refusal lines the
// machine grants write for the subject token, actor token, assertion and
// client secret the requests carried. Every request here is refused, so it
// covers only the refusal path; the success path of a token exchange that
// carries an actor token is scanned by the integration tests in
// pkg/authserver.
func TestTokenHandler_Audit_RefusalPathNoSecrets(t *testing.T) {
	t.Parallel()
	handler, _, log := auditedHandlerTestSetup(t)
	const (
		subjectToken = "subject-token-secret-value"
		actorToken   = "actor-token-secret-value"
		clientSecret = "machine-client-secret-value"
	)
	assertion := unsignedAssertion("JWT")

	for _, form := range []url.Values{
		{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {testAuthClientID},
			"client_secret": {clientSecret}, "subject_token": {subjectToken},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
			"actor_token":        {actorToken}, "actor_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		},
		{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}},
		{"grant_type": {"client_credentials"}, "client_id": {testAuthClientID}, "client_secret": {clientSecret}},
	} {
		postToken(handler, form)
	}

	written := log.String()
	require.Len(t, log.events(t), 3, "one refusal per request")
	for name, secret := range map[string]string{
		"subject token":     subjectToken,
		"actor token":       actorToken,
		"assertion":         assertion,
		"assertion payload": strings.Split(assertion, ".")[1],
		"client secret":     clientSecret,
	} {
		assert.NotContains(t, written, secret, "the audit log must not contain the %s", name)
	}
	audittest.NewChecker(audittest.WithSecrets(subjectToken, actorToken, assertion, clientSecret)).
		AssertConforms(t, []byte(written))
}

func TestTokenHandler_Audit_Refusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// run performs the refused request on a fresh handler and returns
		// its response.
		run        func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder
		wantType   string
		wantReason string
		wantStatus int
		// wantPrior is the number of events run writes before the refusal,
		// such as the issue event of the tokens it refreshes.
		wantPrior    int
		wantSubjects func(t *testing.T, s *testStorageState) map[string]any
	}{
		{
			name: "code exchange with a wrong PKCE verifier",
			run: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				code := simulateAuthorizeFlow(t, h, s, auditTestResource)
				return postToken(h, codeExchangeForm(code, strings.Repeat("w", 43)))
			},
			wantType:   audit.EventTypeAuthServerTokenIssue,
			wantReason: "invalid_grant",
			wantStatus: http.StatusBadRequest,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      testAuthClientID,
				}
			},
		},
		{
			name: "refresh whose resource differs from the authorized audience",
			run: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				_, tokens := issueTokens(t, h, s)
				return postToken(h, refreshForm(tokens.RefreshToken, "https://other.example.com"))
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_target",
			wantStatus: http.StatusBadRequest,
			wantPrior:  1,
			wantSubjects: func(t *testing.T, s *testStorageState) map[string]any {
				t.Helper()
				require.Len(t, s.users, 1)
				var userID string
				for id := range s.users {
					userID = id
				}
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
					coreaudit.SubjectKeyUserID:        userID,
					coreaudit.SubjectKeyIssuer:        testAuthIssuer,
					coreaudit.SubjectKeyClientID:      testAuthClientID,
				}
			},
		},
		{
			name: "unknown client",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{
					"grant_type": {"refresh_token"}, "client_id": {"unknown-client"}, "refresh_token": {"x"},
				})
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      "unknown-client",
				}
			},
		},
		{
			// The provider trims and drops empty parts of the grant_type value, so a
			// padded value is served as refresh_token and must be audited.
			name: "padded grant type",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{
					"grant_type": {" refresh_token\t "}, "client_id": {"unknown-client"}, "refresh_token": {"x"},
				})
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      "unknown-client",
				}
			},
		},
		{
			name: "unknown client named only by HTTP Basic credentials",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}},
					withBasicAuth(url.QueryEscape(auditTestCIMDClientID)))
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      auditTestCIMDClientID,
				}
			},
		},
		{
			// The provider refuses a Basic user name it cannot decode, and
			// the event names the raw user name.
			name: "HTTP Basic user name that does not decode",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}},
					withBasicAuth("bad%zzclient"))
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      "bad%zzclient",
				}
			},
		},
		{
			// With a client assertion the event still names the form's
			// client_id, the id the provider reads first; the id inside the
			// assertion is not read.
			name: "client assertion with HTTP Basic credentials",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{
					"grant_type": {"refresh_token"}, "client_id": {"form-client"}, "refresh_token": {"x"},
					"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
					"client_assertion":      {"not-a-jwt"},
				}, withBasicAuth("basic-client"))
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      "form-client",
				}
			},
		},
		{
			// The provider reads the form's client_id first and refuses a
			// request whose Basic user name differs, so the event names the
			// form's client_id.
			name: "HTTP Basic credentials and a form client_id",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, url.Values{
					"grant_type": {"refresh_token"}, "client_id": {"form-client"}, "refresh_token": {"x"},
				}, withBasicAuth("basic-client"))
			},
			wantType:   audit.EventTypeAuthServerTokenRefresh,
			wantReason: "invalid_client",
			wantStatus: http.StatusUnauthorized,
			wantSubjects: func(*testing.T, *testStorageState) map[string]any {
				return map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      "form-client",
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, log := auditedHandlerTestSetup(t)
			rec := tt.run(t, handler, storState)

			// The same request to a handler without an auditor gets the same
			// response.
			plain, plainState, _ := handlerTestSetup(t)
			plainRec := tt.run(t, plain, plainState)
			assert.Equal(t, tt.wantStatus, rec.Code, rec.Body.String())
			assert.Equal(t, plainRec.Code, rec.Code)
			assert.Equal(t, plainRec.Body.String(), rec.Body.String())
			assert.Equal(t, plainRec.Header(), rec.Header())

			events := log.tokenEvents(t)
			require.Len(t, events, tt.wantPrior+1)
			event := events[tt.wantPrior]
			assert.Equal(t, tt.wantType, event["type"])
			assert.Equal(t, audit.OutcomeDenied, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, tt.wantSubjects(t, storState), event["subjects"])
			assert.Equal(t, map[string]any{"type": "token_endpoint", "id": ""}, event["target"])
		})
	}
}

// TestTokenHandler_Audit_MachineRefusals pins that a refused token exchange
// or jwt-bearer request writes one event of its type with the OAuth error
// code of the response as the reason, outcome denied for a 4xx and error for
// a 5xx, and an anonymous actor naming the client the provider authenticated
// or, before it authenticated one, the client id the request claims. The
// response equals that of a handler without an auditor. Every grant shares
// writeError, so the 5xx mapping to outcome error that this test server
// cannot reach for these grants is pinned by TestTokenHandler_Audit_ServerError.
func TestTokenHandler_Audit_MachineRefusals(t *testing.T) {
	t.Parallel()

	tokenExchange := func(clientID string) url.Values {
		form := url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token":      {"subject-token-value"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		}
		if clientID != "" {
			form.Set("client_id", clientID)
		}
		return form
	}
	jwtBearer := func(clientID string) url.Values {
		form := url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {unsignedAssertion("JWT")},
		}
		if clientID != "" {
			form.Set("client_id", clientID)
		}
		return form
	}
	tests := []struct {
		name        string
		form        url.Values
		wantType    string
		wantOutcome string
		// wantClientID is the client id the anonymous actor names, or empty
		// when it names none.
		wantClientID string
	}{
		{
			name:         "token exchange by an unknown client",
			form:         tokenExchange("unknown-client"),
			wantType:     audit.EventTypeAuthServerTokenExchange,
			wantOutcome:  audit.OutcomeDenied,
			wantClientID: "unknown-client",
		},
		{
			name:         "token exchange by a registered client",
			form:         tokenExchange(testAuthClientID),
			wantType:     audit.EventTypeAuthServerTokenExchange,
			wantOutcome:  audit.OutcomeDenied,
			wantClientID: testAuthClientID,
		},
		{
			name:        "jwt-bearer with no client",
			form:        jwtBearer(""),
			wantType:    audit.EventTypeAuthServerTokenIssue,
			wantOutcome: audit.OutcomeDenied,
		},
		{
			name:         "jwt-bearer by an unknown client",
			form:         jwtBearer("unknown-client"),
			wantType:     audit.EventTypeAuthServerTokenIssue,
			wantOutcome:  audit.OutcomeDenied,
			wantClientID: "unknown-client",
		},
		{
			name:         "jwt-bearer by a registered client",
			form:         jwtBearer(testAuthClientID),
			wantType:     audit.EventTypeAuthServerTokenIssue,
			wantOutcome:  audit.OutcomeDenied,
			wantClientID: testAuthClientID,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, _, log := auditedHandlerTestSetup(t)
			rec := postToken(handler, tt.form)

			plain, _, _ := handlerTestSetup(t)
			plainRec := postToken(plain, tt.form)
			assert.Equal(t, plainRec.Code, rec.Code)
			assert.Equal(t, plainRec.Body.String(), rec.Body.String())
			assert.Equal(t, plainRec.Header(), rec.Header())
			require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest, rec.Body.String())
			require.Less(t, rec.Code, http.StatusInternalServerError, rec.Body.String())
			var body struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
			require.NotEmpty(t, body.Error)

			events := log.tokenEvents(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, tt.wantType, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, body.Error, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason],
				"the reason is the OAuth error code of the response")
			wantSubjects := map[string]any{coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous)}
			if tt.wantClientID != "" {
				wantSubjects[coreaudit.SubjectKeyClientID] = tt.wantClientID
			}
			assert.Equal(t, wantSubjects, event["subjects"])
			assert.Equal(t, map[string]any{"type": "token_endpoint", "id": ""}, event["target"])
			audittest.NewChecker().AssertConforms(t, []byte(log.String()))
		})
	}
}

// TestTokenAudit_AnonymousActor pins which client an anonymous event names:
// the one the provider authenticated when the access request has one, else the
// one the request claims.
func TestTokenAudit_AnonymousActor(t *testing.T) {
	t.Parallel()
	withClient := func(id string) oauth2.AccessRequester {
		request := oauth2.NewAccessRequest(session.New("", "", "", session.UserClaims{}))
		if id != "" {
			request.Client = &oauth2.DefaultClient{ID: id}
		}
		return request
	}
	tests := []struct {
		name    string
		request oauth2.AccessRequester
		want    string
	}{
		{name: "no access request", want: "claimed-client"},
		{name: "access request without a client", request: withClient(""), want: "claimed-client"},
		{name: "client the provider authenticated", request: withClient("authenticated-client"), want: "authenticated-client"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/oauth/token",
				strings.NewReader(url.Values{"client_id": {"claimed-client"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			require.NoError(t, req.ParseForm())
			trail := tokenAudit{req: req}

			assert.Equal(t, coreaudit.NewAnonymousActor(coreaudit.WithActorClientID(tt.want)),
				trail.anonymousActor(tt.request))
		})
	}
}

// TestTokenHandler_Audit_ClaimedClientIDBounded pins that a huge claimed
// client id cannot make an anonymous refusal write a huge line:
// toolhive-core's builder cuts every subjects value to MaxActorStringBytes and
// records the cut, so each line stays within MaxLineBytes.
func TestTokenHandler_Audit_ClaimedClientIDBounded(t *testing.T) {
	t.Parallel()
	handler, _, log := auditedHandlerTestSetup(t)
	hugeClientID := strings.Repeat("c", 1<<20)

	rec := postToken(handler, url.Values{
		"grant_type": {"refresh_token"}, "client_id": {hugeClientID}, "refresh_token": {"x"},
	})
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	require.Len(t, lines, 1)
	assert.LessOrEqual(t, len(lines[0])+1, coreaudit.MaxLineBytes)
	event := log.events(t)[0]
	clientID, ok := eventObject(t, event, "subjects")[coreaudit.SubjectKeyClientID].(string)
	require.True(t, ok)
	assert.LessOrEqual(t, len(clientID), coreaudit.MaxActorStringBytes)
	assert.True(t, strings.HasPrefix(hugeClientID, clientID), "the client id is cut, not replaced")
	assert.Contains(t, eventExtra(t, event), coreaudit.MetadataExtraKeyTruncated)
}

func TestTokenHandler_Audit_CIMDRateLimited(t *testing.T) {
	t.Parallel()
	handler, _, log := auditedHandlerTestSetup(t,
		withGetClientErrorAfterCalls(0, oauth2.ErrNotFound.WithWrap(storage.ErrCIMDRateLimited)))

	rec := postToken(handler, url.Values{
		"grant_type": {"authorization_code"},
		"client_id":  {auditTestCIMDClientID},
		"code":       {"some-code"},
	})

	assertOAuthRateLimited(t, rec)
	events := log.tokenEvents(t)
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDenied, events[0]["outcome"])
	assert.Equal(t, "cimd_rate_limited", eventExtra(t, events[0])[coreaudit.MetadataExtraKeyReason])
	assert.Equal(t, map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
		coreaudit.SubjectKeyClientID:      auditTestCIMDClientID,
	}, events[0]["subjects"])
}

func TestTokenHandler_Audit_RefusalLimited(t *testing.T) {
	t.Parallel()
	handler, _, log := auditedHandlerTestSetup(t)
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"unknown-client"},
		"code": {"x"}, "code_verifier": {testPKCEVerifier},
	}
	plain, _, _ := handlerTestSetup(t)
	want := postToken(plain, form)

	const requests = 1000
	for range requests {
		rec := postToken(handler, form)
		require.Equal(t, want.Code, rec.Code)
		require.Equal(t, want.Body.String(), rec.Body.String())
	}
	// The limiter writes at most its anonymous budget of lines a minute, the
	// overflow summary it writes when the window closes included.
	assert.LessOrEqual(t, len(log.events(t)), coreaudit.AnonymousRefusalBudget-1)
	assert.NotEmpty(t, log.events(t))
}

func TestTokenHandler_Audit_ServerError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// opt makes storage fail the request with a 5xx.
		opt baseTestSetupOption
		// run performs the failing request on a fresh handler and returns its
		// response.
		run          func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder
		wantType     string
		wantSubjects func(t *testing.T, subjects map[string]any)
	}{
		{
			name: "code exchange whose token cannot be stored",
			opt:  withCreateAccessTokenSessionError(errors.New("storage unavailable")),
			run: func(t *testing.T, h *Handler, s *testStorageState) *httptest.ResponseRecorder {
				t.Helper()
				code := simulateAuthorizeFlow(t, h, s, auditTestResource)
				return postToken(h, codeExchangeForm(code, testPKCEVerifier))
			},
			wantType: audit.EventTypeAuthServerTokenIssue,
			wantSubjects: func(t *testing.T, subjects map[string]any) {
				t.Helper()
				assert.Equal(t, string(coreaudit.PrincipalKindUser), subjects[coreaudit.SubjectKeyPrincipalKind])
				assert.NotEmpty(t, subjects[coreaudit.SubjectKeyUserID])
				assert.Equal(t, testAuthClientID, subjects[coreaudit.SubjectKeyClientID])
			},
		},
		{
			// The session is unknown when storage fails the refresh token
			// lookup, so the event names no user.
			name: "refresh whose session cannot be read",
			opt:  withGetRefreshTokenSessionError(errors.New("storage unavailable")),
			run: func(_ *testing.T, h *Handler, _ *testStorageState) *httptest.ResponseRecorder {
				return postToken(h, refreshForm("some-refresh-token"))
			},
			wantType: audit.EventTypeAuthServerTokenRefresh,
			wantSubjects: func(t *testing.T, subjects map[string]any) {
				t.Helper()
				assert.Equal(t, map[string]any{
					coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
					coreaudit.SubjectKeyClientID:      testAuthClientID,
				}, subjects)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, log := auditedHandlerTestSetup(t, tt.opt)
			rec := tt.run(t, handler, storState)

			// The same request to a handler without an auditor gets the same
			// response.
			plain, plainState, _ := handlerTestSetup(t, tt.opt)
			plainRec := tt.run(t, plain, plainState)
			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, plainRec.Body.String(), rec.Body.String())

			events := log.tokenEvents(t)
			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, tt.wantType, event["type"])
			assert.Equal(t, audit.OutcomeError, event["outcome"])
			assert.Equal(t, "server_error", eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			tt.wantSubjects(t, eventObject(t, event, "subjects"))
		})
	}
}

func TestTokenHandler_Audit_NoSecrets(t *testing.T) {
	t.Parallel()
	handler, storState, log := auditedHandlerTestSetup(t)
	const clientSecret = "confidential-client-secret-value"
	const wrongVerifier = "wrong-verifier-wrong-verifier-wrong-verifier-0"

	code, tokens := issueTokens(t, handler, storState)
	refreshed := postToken(handler, refreshForm(tokens.RefreshToken))
	require.Equal(t, http.StatusOK, refreshed.Code, refreshed.Body.String())
	var second tokenResponse
	require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &second))
	// Refused: a replayed code, a wrong verifier, a refresh for another
	// resource, and a client authenticating with a secret.
	postToken(handler, codeExchangeForm(code, testPKCEVerifier))
	otherCode := simulateAuthorizeFlow(t, handler, storState, auditTestResource)
	postToken(handler, codeExchangeForm(otherCode, wrongVerifier))
	postToken(handler, refreshForm(second.RefreshToken, "https://other.example.com"))
	basic := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(
		url.Values{"grant_type": {"refresh_token"}, "refresh_token": {second.RefreshToken}}.Encode()))
	basic.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basic.SetBasicAuth(testAuthClientID, clientSecret)
	basic = basic.WithContext(coreaudit.ContextWithRequestID(basic.Context(), auditTestRequestID))
	handler.TokenHandler(httptest.NewRecorder(), basic)

	written := log.String()
	require.Len(t, log.tokenEvents(t), 6)
	for name, secret := range map[string]string{
		"authorization code":    code,
		"second code":           otherCode,
		"PKCE verifier":         testPKCEVerifier,
		"wrong PKCE verifier":   wrongVerifier,
		"access token":          tokens.AccessToken,
		"refresh token":         tokens.RefreshToken,
		"refreshed access":      second.AccessToken,
		"refreshed refresh":     second.RefreshToken,
		"client secret":         clientSecret,
		"refresh token payload": strings.Split(tokens.RefreshToken, ".")[0],
	} {
		assert.NotContains(t, written, secret, "the audit log must not contain the %s", name)
	}
	audittest.NewChecker(audittest.WithSecrets(
		code, otherCode, testPKCEVerifier, wrongVerifier, clientSecret,
		tokens.AccessToken, tokens.RefreshToken, second.AccessToken, second.RefreshToken,
	)).AssertConforms(t, []byte(written))
}

// failingHandler is a slog handler whose every Handle fails.
type failingHandler struct{}

func (failingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (failingHandler) Handle(context.Context, slog.Record) error {
	return errors.New("audit sink down")
}
func (h failingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h failingHandler) WithGroup(string) slog.Handler      { return h }

func TestTokenHandler_Audit_WriteFailure(t *testing.T) {
	t.Parallel()

	newFailing := func(t *testing.T) (*Handler, *testStorageState) {
		t.Helper()
		handler, storState, _ := handlerTestSetup(t)
		auditor, err := audit.NewAuthServerAuditor(&audit.Config{}, audit.WithLogger(slog.New(failingHandler{})))
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, auditor.Close()) })
		WithAuditor(auditor)(handler)
		return handler, storState
	}

	t.Run("refusals are byte-for-byte unchanged", func(t *testing.T) {
		t.Parallel()
		handler, storState := newFailing(t)
		plain, plainState, _ := handlerTestSetup(t)
		for _, form := range []url.Values{
			{"grant_type": {"refresh_token"}, "client_id": {"unknown-client"}, "refresh_token": {"x"}},
			codeExchangeForm("not-a-code", testPKCEVerifier),
		} {
			rec, plainRec := postToken(handler, form), postToken(plain, form)
			assert.Equal(t, plainRec.Code, rec.Code)
			assert.Equal(t, plainRec.Header(), rec.Header())
			assert.Equal(t, plainRec.Body.Bytes(), rec.Body.Bytes())
		}
		code := simulateAuthorizeFlow(t, handler, storState, auditTestResource)
		plainCode := simulateAuthorizeFlow(t, plain, plainState, auditTestResource)
		rec := postToken(handler, codeExchangeForm(code, strings.Repeat("w", 43)))
		plainRec := postToken(plain, codeExchangeForm(plainCode, strings.Repeat("w", 43)))
		assert.Equal(t, plainRec.Code, rec.Code)
		assert.Equal(t, plainRec.Body.Bytes(), rec.Body.Bytes())
	})

	t.Run("issued tokens are served as without an auditor", func(t *testing.T) {
		t.Parallel()
		handler, storState := newFailing(t)
		plain, plainState, _ := handlerTestSetup(t)
		code := simulateAuthorizeFlow(t, handler, storState, auditTestResource)
		plainCode := simulateAuthorizeFlow(t, plain, plainState, auditTestResource)
		rec := postToken(handler, codeExchangeForm(code, testPKCEVerifier))
		plainRec := postToken(plain, codeExchangeForm(plainCode, testPKCEVerifier))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, plainRec.Header(), rec.Header())
		// Tokens differ between servers; the response members do not.
		var got, want map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.NoError(t, json.Unmarshal(plainRec.Body.Bytes(), &want))
		assert.ElementsMatch(t, mapKeys(want), mapKeys(got))
	})
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestTokenHandler_Audit_Source(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		setup       []baseTestSetupOption
		run         func(t *testing.T, h *Handler, s *testStorageState)
		wantOutcome string
		wantSource  map[string]any
	}{
		{
			name: "success",
			run: func(t *testing.T, h *Handler, s *testStorageState) {
				t.Helper()
				issueTokens(t, h, s)
			},
			wantOutcome: audit.OutcomeSuccess,
			wantSource:  map[string]any{"type": audit.SourceTypeNetwork, "value": auditTestRemoteIP},
		},
		{
			name:  "error with a user actor",
			setup: []baseTestSetupOption{withCreateAccessTokenSessionError(errors.New("storage unavailable"))},
			run: func(t *testing.T, h *Handler, s *testStorageState) {
				t.Helper()
				code := simulateAuthorizeFlow(t, h, s, auditTestResource)
				postToken(h, codeExchangeForm(code, testPKCEVerifier))
			},
			wantOutcome: audit.OutcomeError,
			wantSource:  map[string]any{"type": audit.SourceTypeNetwork, "value": auditTestRemoteIP},
		},
		{
			name: "refusal",
			run: func(_ *testing.T, h *Handler, _ *testStorageState) {
				postToken(h, codeExchangeForm("not-a-code", testPKCEVerifier))
			},
			wantOutcome: audit.OutcomeDenied,
			// A refusal never records the caller's address.
			wantSource: map[string]any{"type": audit.SourceTypeLocal},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler, storState, log := auditedHandlerTestSetup(t, tt.setup...)
			tt.run(t, handler, storState)

			events := log.tokenEvents(t)
			require.Len(t, events, 1)
			event := events[0]
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			source := eventObject(t, event, "source")
			for key, want := range tt.wantSource {
				assert.Equal(t, want, source[key], "source.%s", key)
			}
			assert.Equal(t, auditTestRequestID, eventExtra(t, event)[coreaudit.MetadataExtraKeyRequestID])
		})
	}
}

func TestSingleGrantType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value string
		want  string
	}{
		{"refresh_token", "refresh_token"},
		{"refresh_token ", "refresh_token"},
		{"  authorization_code", "authorization_code"},
		{"\trefresh_token\t", "refresh_token"},
		{"authorization_code refresh_token", ""},
		{"", ""},
		{"   ", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, singleGrantType(tt.value), "value %q", tt.value)
	}
}

// devicePollHandler returns the device verification test handler serving the
// RFC 8628 device_code grant at its token endpoint, with polls closer together
// than minInterval answered slow_down, an auditor writing to the returned log,
// and the device code of a pending device request. The handler cannot issue a
// token: only the poll answers before the user decides are under test.
func devicePollHandler(t *testing.T, minInterval time.Duration) (*Handler, *auditLog, string) {
	t.Helper()
	h, _ := setupDeviceVerificationHandler(t)
	h.config.TokenEndpointHandlers.Append(&deviceflow.Handler{
		DeviceStorage: h.deviceStorage,
		Config:        h.config.Config,
		MinInterval:   minInterval,
	})
	deviceCode, _ := issueDeviceCode(t, h)
	return h, withTestAuditor(t, h, &audit.Config{}), deviceCode
}

func devicePollForm(deviceCode string) url.Values {
	return url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id":   {"device-client"},
		"device_code": {deviceCode},
	}
}

// TestTokenHandler_Audit_DevicePolls pins isDevicePollAnswer from both sides:
// authorization_pending and slow_down, the answers that tell a healthy device
// to keep polling, write no event, while a poll answered with any other error
// is still a refusal.
func TestTokenHandler_Audit_DevicePolls(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		minInterval time.Duration
		// prepare changes the device request before the polls.
		prepare func(t *testing.T, h *Handler, deviceCode string)
		// wantErrors are the OAuth error codes the polls get, one poll each.
		wantErrors []string
		// wantRefusal is the reason of the one refusal the polls write, or
		// empty when they write nothing.
		wantRefusal string
	}{
		{
			name:        "authorization_pending then slow_down write nothing",
			minInterval: time.Hour,
			wantErrors:  []string{"authorization_pending", "slow_down"},
		},
		{
			name: "access_denied is a refusal",
			prepare: func(t *testing.T, h *Handler, deviceCode string) {
				t.Helper()
				require.NoError(t, h.deviceStorage.MarkDeviceRequestDenied(context.Background(), deviceCode))
			},
			wantErrors:  []string{"access_denied"},
			wantRefusal: "access_denied",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, log, deviceCode := devicePollHandler(t, tt.minInterval)
			if tt.prepare != nil {
				tt.prepare(t, h, deviceCode)
			}

			for _, wantErr := range tt.wantErrors {
				rec := postToken(h, devicePollForm(deviceCode))
				require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest, rec.Body.String())
				var body struct {
					Error string `json:"error"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
				require.Equal(t, wantErr, body.Error)
			}

			events := log.events(t)
			if tt.wantRefusal == "" {
				assert.Empty(t, events, "a poll told to keep waiting writes no event: %s", log.String())
				return
			}
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerTokenIssue, event["type"])
			assert.Equal(t, audit.OutcomeDenied, event["outcome"])
			assert.Equal(t, tt.wantRefusal, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      "device-client",
			}, eventObject(t, event, "subjects"))
			assert.NotContains(t, log.String(), deviceCode, "the event never records the device code")
			audittest.NewChecker(audittest.WithSecrets(deviceCode)).AssertConforms(t, []byte(log.String()))
		})
	}
}
