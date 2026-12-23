// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// readSingleAuditEvent reads the audit log file at path and decodes exactly
// one newline-delimited JSON event, failing the test if there isn't exactly one.
func readSingleAuditEvent(t *testing.T, path string) map[string]any {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, strings.TrimSpace(string(data)), "audit log is empty; expected one event")

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 1, "expected exactly one audit event, got: %q", string(data))

	var event map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &event))
	return event
}

// signTestJWT signs a JWT with key using the standard test issuer/audience and
// a 30-minute expiry, embedding subject and any extraClaims (e.g. "client_id"
// for a delegation act claim). extraClaims may be nil.
func signTestJWT(t *testing.T, key *rsa.PrivateKey, subject string, extraClaims map[string]any) string {
	t.Helper()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"),
	)
	require.NoError(t, err)

	now := time.Now()
	builder := jwt.Signed(signer).
		Claims(jwt.Claims{
			Issuer:   testIssuer,
			Subject:  subject,
			Audience: jwt.Audience{testAudience},
			Expiry:   jwt.NewNumericDate(now.Add(30 * time.Minute)),
			IssuedAt: jwt.NewNumericDate(now),
		})
	if extraClaims != nil {
		builder = builder.Claims(extraClaims)
	}
	token, err := builder.Serialize()
	require.NoError(t, err)
	return token
}

// exchangeForDelegatedToken performs an RFC 8693 token exchange against
// serverURL using the given confidential client credentials and subject
// token, and returns the resulting delegated access token.
func exchangeForDelegatedToken(t *testing.T, serverURL, clientID, clientSecret, subjectToken string) string {
	t.Helper()

	resp := makeTokenRequest(t, serverURL, url.Values{
		"grant_type":         {oauthproto.GrantTypeTokenExchange},
		"subject_token":      {subjectToken},
		"subject_token_type": {oauthproto.TokenTypeAccessToken},
		"client_id":          {clientID},
		"client_secret":      {clientSecret},
	})
	defer resp.Body.Close()
	body := parseTokenResponse(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode,
		"token exchange should succeed, got %d (body: %v)", resp.StatusCode, body)
	delegated, ok := body["access_token"].(string)
	require.True(t, ok, "access_token should be a string")
	require.NotEmpty(t, delegated)
	return delegated
}

// auditEventForToken runs token through the audit(auth(stub)) middleware
// chain — audit outermost, auth innermost — and returns the single resulting
// audit event. The stub handler does not re-publish the identity itself: this
// pins that TokenValidator.Middleware alone publishes the validated identity
// to the audit holder via the IdentityHolder read-back.
func auditEventForToken(t *testing.T, key *rsa.PrivateKey, token, validationMsg string) map[string]any {
	t.Helper()
	return auditEventForTokenWithConfig(t, key, token, validationMsg, audit.Config{})
}

// auditEventForTokenWithConfig is auditEventForToken for tests that need a
// non-default audit.Config (e.g. MaxDelegationDepth). cfg is taken by value
// and its LogFile field is set on the local copy, so the caller's config is
// never mutated.
func auditEventForTokenWithConfig(
	t *testing.T, key *rsa.PrivateKey, token, validationMsg string, cfg audit.Config,
) map[string]any {
	t.Helper()

	// Build a validator that trusts the server's issuer and keys, exactly like
	// the middleware in front of a protected resource server. The in-process
	// key provider avoids self-referential HTTP JWKS fetches.
	validator, err := auth.NewTokenValidator(context.Background(), auth.TokenValidatorConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
	}, auth.WithKeyProvider(&testKeyProvider{key: key}))
	require.NoError(t, err)

	cfg.LogFile = filepath.Join(t.TempDir(), "audit.log")
	auditor, err := audit.NewAuditorWithTransport(&cfg, "streamable-http")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, auditor.Close())
	})

	stub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	auditor.Middleware(validator.Middleware(stub)).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, validationMsg)

	return readSingleAuditEvent(t, cfg.LogFile)
}

// TestIntegration_TokenExchange_AuditDelegationChain proves the end-to-end
// audit story for RFC 8693 delegation: a delegated token minted by the real
// token-exchange handler is validated by the auth middleware, and the audit
// middleware emits an event whose delegation chain records the acting agent.
func TestIntegration_TokenExchange_AuditDelegationChain(t *testing.T) {
	t.Parallel()

	const (
		agentClientID     = "test-audit-agent-client"
		agentClientSecret = "test-audit-agent-secret"
		delegatedUserSub  = "audit-delegated-user-sub"
	)

	agentClient, err := registration.New(registration.Config{
		ID:                      agentClientID,
		Secret:                  agentClientSecret,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
		GrantTypes:              []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                  registration.DefaultScopes,
		Audience:                []string{testAudience},
	})
	require.NoError(t, err)

	m := startMockOIDC(t)
	ts := setupTestServerWithMockOIDC(t, m, withExtraClient(agentClient))

	// Mint the subject token (user) signed by the server's key.
	subjectToken := signTestJWT(t, ts.PrivateKey, delegatedUserSub, map[string]any{
		"client_id": agentClientID,
	})

	// Exchange it for a delegated token carrying act.sub = agent.
	delegated := exchangeForDelegatedToken(t, ts.Server.URL, agentClientID, agentClientSecret, subjectToken)

	// Chain: audit (outer) -> auth -> bare stub handler.
	event := auditEventForToken(t, ts.PrivateKey, delegated,
		"delegated token must validate through the auth middleware")

	subjects, ok := event["subjects"].(map[string]any)
	require.True(t, ok, "subjects should be a map")
	assert.Equal(t, delegatedUserSub, subjects["user_id"],
		"audit subject must be the delegated user, not the agent")

	chain, ok := event["delegation"].(map[string]any)
	require.True(t, ok, "delegation must be present in the audit event")
	assert.Equal(t, false, chain["truncated"])
	assert.Equal(t, float64(0), chain["omitted"])
	assert.Equal(t, false, chain["malformed"])
	hops, ok := chain["chain"].([]any)
	require.True(t, ok, "chain should be an array")
	require.Len(t, hops, 1, "a single exchange yields a single hop")
	hop, ok := hops[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, agentClientID, hop["sub"],
		"the delegation chain must record the acting agent client")
}

// TestIntegration_TokenExchange_AuthServerAuditEvent pins the auth server's
// own event for an RFC 8693 token exchange: one auth_server.token.exchange
// whose actor is the delegated user and whose delegation chain names the
// acting agent from the issued token's act claim, never the subject token or
// the actor token the request carried.
func TestIntegration_TokenExchange_AuthServerAuditEvent(t *testing.T) {
	t.Parallel()

	const (
		agentClientID     = "test-exchange-audit-agent"
		agentClientSecret = "test-exchange-audit-secret"
		delegatedUserSub  = "exchange-audit-user-sub"
	)
	agentClient, err := registration.New(registration.Config{
		ID:                      agentClientID,
		Secret:                  agentClientSecret,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
		GrantTypes:              []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                  registration.DefaultScopes,
		Audience:                []string{testAudience},
	})
	require.NoError(t, err)
	ts, logFile := startAuditedServer(t, withExtraClient(agentClient))

	subjectToken := signTestJWT(t, ts.PrivateKey, delegatedUserSub, map[string]any{"client_id": agentClientID})
	// A self-issued actor token naming the agent itself, which the exchange
	// accepts; the success event must not carry it.
	actorToken := signTestJWT(t, ts.PrivateKey, agentClientID, map[string]any{"client_id": agentClientID})
	resp := makeTokenRequest(t, ts.Server.URL, url.Values{
		"grant_type":           {oauthproto.GrantTypeTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {oauthproto.TokenTypeAccessToken},
		"actor_token":          {actorToken},
		"actor_token_type":     {oauthproto.TokenTypeAccessToken},
		"requested_token_type": {oauthproto.TokenTypeAccessToken},
		"audience":             {testAudience},
		"client_id":            {agentClientID},
		"client_secret":        {agentClientSecret},
	})
	defer resp.Body.Close()
	body := parseTokenResponse(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "token exchange with an actor token should succeed: %v", body)
	delegated, ok := body["access_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, delegated)

	events := eventsOfType(readAuditLog(t, logFile), audit.EventTypeAuthServerTokenExchange)
	require.Len(t, events, 1)
	event := events[0]
	assert.Equal(t, audit.OutcomeSuccess, event["outcome"])
	assert.Equal(t, map[string]any{
		"principal_kind": "user",
		"user_id":        delegatedUserSub,
		"issuer":         testIssuer,
		"client_id":      agentClientID,
	}, event["subjects"])
	target, ok := event["target"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "access_token", target["type"])
	assert.Equal(t, unverifiedClaims(t, delegated)["jti"], target["id"])
	assert.Equal(t, oauthproto.GrantTypeTokenExchange, target["grant_type"])
	claims := unverifiedClaims(t, delegated)
	assert.Equal(t, claims["sub"], event["subjects"].(map[string]any)["user_id"], "the subject is the issued token's sub")
	assert.Equal(t, claims["client_id"], event["subjects"].(map[string]any)["client_id"],
		"the client is the exchange client the issued token names")
	assert.Equal(t, oauthproto.TokenTypeAccessToken, target["requested_token_type"])
	assert.Equal(t, audienceString(t, claims["aud"]), target["audience"], "the audience is the issued token's")
	// A delegated token links no upstream session, so the exchange releases
	// no upstream credentials and the event names no upstream provider.
	assert.NotContains(t, claims, "tsid")
	assert.NotContains(t, target, "upstream_provider")
	assert.NotContains(t, target, "tsid")

	act, ok := claims["act"].(map[string]any)
	require.True(t, ok, "the issued token carries an act claim")
	chain, ok := event["delegation"].(map[string]any)
	require.True(t, ok, "the event carries the delegation chain")
	hops, ok := chain["chain"].([]any)
	require.True(t, ok)
	require.Len(t, hops, 1)
	hop, ok := hops[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, act["sub"], hop["sub"], "the chain names the actor of the issued token's act claim")
	assert.Equal(t, agentClientID, hop["sub"])

	// The token exchange handler refuses a subject token it cannot verify;
	// the refusal is the confidential exchange client's, which the server
	// authenticated, as a service account.
	refused := makeTokenRequest(t, ts.Server.URL, url.Values{
		"grant_type":         {oauthproto.GrantTypeTokenExchange},
		"subject_token":      {"not-a-jwt"},
		"subject_token_type": {oauthproto.TokenTypeAccessToken},
		"client_id":          {agentClientID},
		"client_secret":      {agentClientSecret},
	})
	defer refused.Body.Close()
	refusedBody := parseTokenResponse(t, refused)
	require.Equal(t, http.StatusBadRequest, refused.StatusCode, refusedBody)
	events = eventsOfType(readAuditLog(t, logFile), audit.EventTypeAuthServerTokenExchange)
	require.Len(t, events, 2)
	refusal := events[1]
	assert.Equal(t, audit.OutcomeDenied, refusal["outcome"])
	assert.Equal(t, map[string]any{"principal_kind": "service_account", "user_id": agentClientID}, refusal["subjects"])
	refusalExtra, ok := refusal["metadata"].(map[string]any)["extra"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, refusedBody["error"], refusalExtra["reason"], "the reason is the OAuth error code of the response")

	raw, err := os.ReadFile(logFile)
	require.NoError(t, err)
	for _, secret := range []string{
		subjectToken, actorToken, strings.Split(actorToken, ".")[1], delegated, agentClientSecret, "not-a-jwt",
	} {
		assert.NotContains(t, string(raw), secret)
	}
}

// audienceString returns the aud claim aud as the space-separated string the
// audit event's audience records.
func audienceString(t *testing.T, aud any) string {
	t.Helper()
	switch v := aud.(type) {
	case string:
		return v
	case []any:
		parts := make([]string, 0, len(v))
		for _, a := range v {
			s, ok := a.(string)
			require.True(t, ok)
			parts = append(parts, s)
		}
		return strings.Join(parts, " ")
	default:
		t.Fatalf("unexpected aud claim %T", aud)
		return ""
	}
}

// TestIntegration_AuditMiddleware_NonDelegatedTokenOmitsDelegationChain is the
// negative companion to TestIntegration_TokenExchange_AuditDelegationChain: a
// plain (non-delegated) token through the same audit(auth(stub)) chain must
// produce an audit event with NO delegation member.
func TestIntegration_AuditMiddleware_NonDelegatedTokenOmitsDelegationChain(t *testing.T) {
	t.Parallel()

	const plainUserSub = "audit-plain-user-sub"

	m := startMockOIDC(t)
	ts := setupTestServerWithMockOIDC(t, m)

	// Mint a plain subject token signed by the server's key (no act claim).
	plainToken := signTestJWT(t, ts.PrivateKey, plainUserSub, nil)

	event := auditEventForToken(t, ts.PrivateKey, plainToken,
		"plain token must validate through the auth middleware")

	subjects, ok := event["subjects"].(map[string]any)
	require.True(t, ok, "subjects should be a map")
	assert.Equal(t, plainUserSub, subjects["user_id"],
		"audit subject must be the authenticated user")

	_, exists := event["delegation"]
	assert.False(t, exists,
		"a non-delegated token must not produce a delegation member")
}

// TestIntegration_TokenAudit_UserIDMatchesMCPAudit pins the join between the
// auth server's audit trail and the MCP audit trail: the user_id on the event
// for the token the server issued is the user_id the MCP audit middleware
// records for a call made with that token.
func TestIntegration_TokenAudit_UserIDMatchesMCPAudit(t *testing.T) {
	t.Parallel()

	ts, logFile := startAuditedServer(t)
	accessToken, _ := loginTokens(t, ts)

	issued := eventsOfType(readAuditLog(t, logFile), audit.EventTypeAuthServerTokenIssue)
	require.Len(t, issued, 1)
	tokenSubjects, ok := issued[0]["subjects"].(map[string]any)
	require.True(t, ok)

	mcpEvent := auditEventForToken(t, ts.PrivateKey, accessToken,
		"the issued token must validate through the auth middleware")
	mcpSubjects, ok := mcpEvent["subjects"].(map[string]any)
	require.True(t, ok)

	require.NotEmpty(t, tokenSubjects["user_id"])
	assert.Equal(t, tokenSubjects["user_id"], mcpSubjects["user_id"],
		"the token event and the MCP event name the same user")
}

// mintTwoHopDelegatedToken produces a token whose second hop is genuine
// production output of a real RFC 8693 token-exchange call — firstAgentClientID
// "delegates" to secondAgentClientID — while the first hop is a hand-signed
// stand-in for an earlier exchange this test never performs. What this pins
// is the handler's nesting direction: the second (real) actor must land at
// chain[0], outermost, with the hand-signed first actor at chain[1].
//
// This AS can honour an RFC 8693 §4.4 may_act claim — checkDelegationConsent
// (handler.go) treats it as the authoritative consent signal and skips the
// client_id binding entirely when present — but no code path anywhere writes
// may_act, and the exchange does not propagate an inbound one:
// pkg/authserver/server/tokenexchange/validator.go:276-281 routes may_act
// into the structured MayAct field so it never lands in Extra, and
// handler.go:160 only ever copies Extra["act"]. So the subject token here
// hand-signs the one claim a may_act-emitting issuer would have written
// (plus a prior "act" entry standing in for that earlier hop); everything
// downstream of it — the consent check, the act-claim nesting, the issued
// token — is genuine production output of a single real exchange.
func mintTwoHopDelegatedToken(t *testing.T) (ts *testServerWithUpstream, delegated, firstAgentClientID, secondAgentClientID string) {
	t.Helper()

	const (
		firstAgent        = "test-first-agent-client"
		secondAgent       = "test-second-agent-client"
		secondAgentSecret = "test-second-agent-secret" //nolint:gosec // test fixture, not a real credential
		delegatedUserSub  = "audit-multi-actor-user-sub"
	)

	secondAgentClient, err := registration.New(registration.Config{
		ID:                      secondAgent,
		Secret:                  secondAgentSecret,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodClientSecretPost,
		GrantTypes:              []string{oauthproto.GrantTypeTokenExchange},
		Scopes:                  registration.DefaultScopes,
		Audience:                []string{testAudience},
	})
	require.NoError(t, err)

	m := startMockOIDC(t)
	ts = setupTestServerWithMockOIDC(t, m, withExtraClient(secondAgentClient))

	subjectToken := signTestJWT(t, ts.PrivateKey, delegatedUserSub, map[string]any{
		"client_id": firstAgent,                         // ignored: may_act wins
		"act":       map[string]any{"sub": firstAgent},  // prior hop
		"may_act":   map[string]any{"sub": secondAgent}, // RFC 8693 §4.4 consent
	})

	delegated = exchangeForDelegatedToken(t, ts.Server.URL, secondAgent, secondAgentSecret, subjectToken)
	return ts, delegated, firstAgent, secondAgent
}

// TestIntegration_TokenExchange_MultiActorDelegationChain proves the
// handler's nesting direction end to end: hop 2 (secondAgentClientID) is
// real handler output from an actual token-exchange call, hop 1
// (firstAgentClientID) is the hand-signed stand-in described on
// mintTwoHopDelegatedToken, and the audit event for the resulting token
// orders the two hops outermost (most recent) first.
func TestIntegration_TokenExchange_MultiActorDelegationChain(t *testing.T) {
	t.Parallel()

	ts, delegated, firstAgentClientID, secondAgentClientID := mintTwoHopDelegatedToken(t)

	event := auditEventForToken(t, ts.PrivateKey, delegated,
		"re-delegated token must validate through the auth middleware")

	chain, ok := event["delegation"].(map[string]any)
	require.True(t, ok, "delegation must be present in the audit event")
	assert.Equal(t, false, chain["truncated"])
	hops, ok := chain["chain"].([]any)
	require.True(t, ok, "chain should be an array")
	require.Len(t, hops, 2, "a re-delegated token yields two hops")

	hop0, ok := hops[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, secondAgentClientID, hop0["sub"],
		"chain[0] (outermost) must be the client that performed the second exchange")
	hop1, ok := hops[1].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, firstAgentClientID, hop1["sub"],
		"chain[1] (innermost) must be the earlier, first-hop actor")
}

// TestIntegration_TokenExchange_TruncatedDelegationChainAuditEvent proves
// that an auditor configured with MaxDelegationDepth: 1 truncates a genuine
// 2-hop delegation chain down to its outermost (most recent) actor.
func TestIntegration_TokenExchange_TruncatedDelegationChainAuditEvent(t *testing.T) {
	t.Parallel()

	ts, delegated, _, secondAgentClientID := mintTwoHopDelegatedToken(t)

	maxDepth := 1
	event := auditEventForTokenWithConfig(t, ts.PrivateKey, delegated,
		"re-delegated token must validate through the auth middleware",
		audit.Config{MaxDelegationDepth: &maxDepth})

	chain, ok := event["delegation"].(map[string]any)
	require.True(t, ok, "delegation must be present in the audit event")
	assert.Equal(t, true, chain["truncated"])
	assert.Equal(t, float64(1), chain["omitted"],
		"one of the two hops must be reported omitted")

	hops, ok := chain["chain"].([]any)
	require.True(t, ok, "chain should be an array")
	require.Len(t, hops, 1, "MaxDelegationDepth=1 must leave exactly one surviving hop")
	hop0, ok := hops[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, secondAgentClientID, hop0["sub"],
		"the surviving hop must be the outermost one")
}
