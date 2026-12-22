// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive-core/jose"
	"github.com/stacklok/toolhive/pkg/authserver/authorizationdetails"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/internal/spiffetest"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const testAgentClientID = "devops-agent"

// newTestHandler creates a TokenExchangeHandler wired to the given test JWKS and
// delegation lifespan. It does not need a full fosite strategy stack because
// HandleTokenEndpointRequest (which is the focus of these tests) does not issue tokens.
func newTestHandler(t *testing.T, tj *testJWKS, delegationLifespan time.Duration) *Handler {
	t.Helper()

	validator, err := NewSelfIssuedTokenValidator(tj.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	return &Handler{
		// HandleHelper is nil — we only test HandleTokenEndpointRequest, not
		// PopulateTokenEndpointResponse, so IssueAccessToken is never called.
		HandleHelper:       nil,
		validator:          validator,
		selfValidator:      validator,
		issuer:             testIssuer,
		delegationLifespan: delegationLifespan,
		allowedAudiences:   []string{testIssuer},
		config: &mockConfig{
			scopeStrategy:    oauth2.ExactScopeStrategy,
			audienceStrategy: oauth2.PrefixResourceStrategy,
		},
	}
}

// newAccessRequest builds a oauth2.AccessRequest for token exchange tests.
func newAccessRequest(t *testing.T, client oauth2.Client, formValues url.Values) *oauth2.AccessRequest {
	t.Helper()

	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeTokenExchange}
	req.Client = client
	req.Form = formValues
	return req
}

// defaultClient returns a confidential client configured for token exchange.
func defaultClient() *oauth2.DefaultClient {
	return &oauth2.DefaultClient{
		ID:         testAgentClientID,
		GrantTypes: oauth2.Arguments{oauthproto.GrantTypeTokenExchange},
		Scopes:     oauth2.Arguments{"openid", "profile"},
		Audience:   []string{testIssuer},
		Public:     false,
	}
}

// defaultFormValues returns the minimum form values for a valid token exchange request.
func defaultFormValues(t *testing.T, tj *testJWKS) url.Values {
	t.Helper()

	token := tj.signToken(t, validClaims(), validExtraClaims())
	return url.Values{
		"grant_type":         {oauthproto.GrantTypeTokenExchange},
		"subject_token":      {token},
		"subject_token_type": {oauthproto.TokenTypeAccessToken},
	}
}

// actFormValues returns valid token exchange form values whose subject token
// carries the given "act" claim.
func actFormValues(t *testing.T, tj *testJWKS, act any) url.Values {
	t.Helper()

	extra := validExtraClaims()
	extra["act"] = act
	form := defaultFormValues(t, tj)
	form.Set("subject_token", tj.signToken(t, validClaims(), extra))
	return form
}

// nestedActChain builds a chain of depth nested "act" maps, each holding a
// distinct "sub", for exercising the delegation-depth cap. depth must be at
// least 1.
func nestedActChain(depth int) map[string]any {
	chain := map[string]any{"sub": fmt.Sprintf("agent-%d", depth-1)}
	for i := depth - 2; i >= 0; i-- {
		chain = map[string]any{"sub": fmt.Sprintf("agent-%d", i), "act": chain}
	}
	return chain
}

// signActorToken creates a self-issued JWT suitable for use as an actor_token.
// The sub claim is set to the given subject, and the "client_id" claim is set
// to testAgentClientID (the authenticated client the token is bound to).
func signActorToken(t *testing.T, tj *testJWKS, subject string) string {
	t.Helper()
	return signActorTokenForClient(t, tj, subject, testAgentClientID)
}

// signActorTokenForClient is signActorToken with an explicit "client_id"
// claim, for exercising the binding check against a client other than
// testAgentClientID.
func signActorTokenForClient(t *testing.T, tj *testJWKS, subject, clientID string) string {
	t.Helper()

	now := time.Now()
	claims := jwt.Claims{
		Subject:  subject,
		Issuer:   testIssuer,
		Audience: jwt.Audience{testIssuer},
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(now),
	}
	return tj.signToken(t, claims, map[string]any{
		"client_id": clientID,
	})
}

func TestTokenExchangeHandler_IDJAGActorToken(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	tests := []struct {
		name    string
		typ     string
		wantErr bool
	}{
		{name: "ID-JAG actor rejected", typ: jose.JWTTypeIDJAG, wantErr: true},
		{name: "ordinary actor accepted", typ: "JWT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newTestHandler(t, tj, 15*time.Minute)
			claims := validClaims()
			claims.Subject = testAgentClientID
			actorToken := tj.signTokenWithType(t, tt.typ, claims, map[string]any{
				"client_id": testAgentClientID,
			})
			form := defaultFormValues(t, tj)
			form.Set("actor_token", actorToken)
			form.Set("actor_token_type", oauthproto.TokenTypeJWT)
			req := newAccessRequest(t, defaultClient(), form)

			err := h.HandleTokenEndpointRequest(context.Background(), req)
			if tt.wantErr {
				require.ErrorIs(t, err, oauth2.ErrInvalidRequest)
				var rfcErr *oauth2.RFC6749Error
				require.ErrorAs(t, err, &rfcErr)
				assert.Contains(t, rfcErr.Reason(), "actor token is invalid")
				return
			}
			require.NoError(t, err)
			sess := req.GetSession().(*session.Session)
			assert.Equal(t, "user-123", sess.JWTClaims.Subject)
			assert.Equal(t, map[string]any{"iss": testIssuer, "sub": testAgentClientID}, sess.JWTClaims.Extra["act"])
		})
	}
}

func TestTokenExchangeHandler_CanHandleTokenEndpointRequest(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	h := newTestHandler(t, tj, 15*time.Minute)

	t.Run("matches token exchange grant type", func(t *testing.T) {
		t.Parallel()
		req := oauth2.NewAccessRequest(&session.Session{})
		req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeTokenExchange}
		assert.True(t, h.CanHandleTokenEndpointRequest(context.Background(), req))
	})

	t.Run("rejects other grant types", func(t *testing.T) {
		t.Parallel()
		req := oauth2.NewAccessRequest(&session.Session{})
		req.GrantTypes = oauth2.Arguments{"client_credentials"}
		assert.False(t, h.CanHandleTokenEndpointRequest(context.Background(), req))
	})
}

func TestTokenExchangeHandler_CanSkipClientAuth(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	h := newTestHandler(t, tj, 15*time.Minute)

	tests := []struct {
		name       string
		grantTypes oauth2.Arguments
		want       bool
	}{
		{name: "token exchange requires authentication", grantTypes: oauth2.Arguments{oauthproto.GrantTypeTokenExchange}},
		{name: "other grants require authentication", grantTypes: oauth2.Arguments{oauthproto.GrantTypeJWTBearer}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := oauth2.NewAccessRequest(&session.Session{})
			req.GrantTypes = tt.grantTypes
			assert.Equal(t, tt.want, h.CanSkipClientAuth(context.Background(), req))
		})
	}
}

func TestTokenExchangeHandler_HandleTokenEndpointRequest(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)

	tests := []struct {
		name         string
		ctx          func(t *testing.T) context.Context
		client       func() *oauth2.DefaultClient
		form         func(t *testing.T) url.Values
		grantTypes   oauth2.Arguments // Override grant type; nil means oauthproto.GrantTypeTokenExchange
		lifespan     time.Duration
		wantErr      bool
		wantErrIs    *oauth2.RFC6749Error // Check errors.Is against this OAuth2 error sentinel
		hintContains string               // Check the fosite error's Reason/Hint field
		check        func(t *testing.T, req *oauth2.AccessRequest)
	}{
		{
			name:     "valid exchange sets act claim and session",
			ctx:      func(_ *testing.T) context.Context { return context.Background() },
			client:   defaultClient,
			form:     func(t *testing.T) url.Values { t.Helper(); return defaultFormValues(t, tj) },
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()

				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")

				// Verify subject is the user from the subject token.
				assert.Equal(t, "user-123", sess.JWTClaims.Subject)

				// Verify the act claim contains the authenticated client's ID.
				actClaim, exists := sess.JWTClaims.Extra["act"]
				require.True(t, exists, "act claim must be present")
				actMap, ok := actClaim.(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])

				// Verify user claims were propagated.
				assert.Equal(t, "Test User", sess.JWTClaims.Extra["name"])
				assert.Equal(t, "test@example.com", sess.JWTClaims.Extra["email"])

				// Verify expiry was set on the session.
				expiry := sess.GetExpiresAt(oauth2.AccessToken)
				assert.False(t, expiry.IsZero(), "access token expiry should be set")
			},
		},
		{
			name:   "missing subject_token",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(_ *testing.T) url.Values {
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "subject_token",
		},
		{
			name:   "missing subject_token_type",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				token := tj.signToken(t, validClaims(), validExtraClaims())
				return url.Values{
					"grant_type":    {oauthproto.GrantTypeTokenExchange},
					"subject_token": {token},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "subject_token_type",
		},
		{
			name:   "invalid subject_token_type",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				token := tj.signToken(t, validClaims(), validExtraClaims())
				return url.Values{
					"grant_type":    {oauthproto.GrantTypeTokenExchange},
					"subject_token": {token},
					// A refresh-token subject belongs to RefreshTokenHandler now, so this
					// case uses another type the access-token handler does not accept.
					"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "subject_token_type",
		},
		{
			name:         "public client rejected",
			ctx:          func(_ *testing.T) context.Context { return context.Background() },
			client:       func() *oauth2.DefaultClient { c := defaultClient(); c.Public = true; return c },
			form:         func(t *testing.T) url.Values { t.Helper(); return defaultFormValues(t, tj) },
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidGrant,
			hintContains: "public",
		},
		{
			name: "subject token client_id mismatch",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.ID = "different-client"
				return c
			},
			form:         func(t *testing.T) url.Values { t.Helper(); return defaultFormValues(t, tj) },
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidGrant,
			hintContains: "different client",
		},
		{
			name:     "actor_token client_id mismatch with authenticated client",
			ctx:      func(_ *testing.T) context.Context { return context.Background() },
			client:   defaultClient,
			lifespan: 15 * time.Minute,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				// The actor_token's client_id claim names a different client
				// than the one authenticating this request, so the binding
				// check must reject it before the actor token's sub is read.
				f.Set("actor_token", signActorTokenForClient(t, tj, "some-actor", "a-different-client"))
				f.Set("actor_token_type", oauthproto.TokenTypeJWT)
				return f
			},
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "does not match the authenticated client identity",
		},
		{
			name:     "invalid actor_token returns invalid_request",
			ctx:      func(_ *testing.T) context.Context { return context.Background() },
			client:   defaultClient,
			lifespan: 15 * time.Minute,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("actor_token", "not-a-valid-jwt")
				f.Set("actor_token_type", oauthproto.TokenTypeJWT)
				return f
			},
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "actor token is invalid",
		},
		{
			name:   "actor_token without actor_token_type",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("actor_token", signActorToken(t, tj, testAgentClientID))
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "actor_token_type",
		},
		{
			name:   "actor_token_type without actor_token",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("actor_token_type", oauthproto.TokenTypeJWT)
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "actor_token_type",
		},
		{
			name:   "id_token actor_token_type rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("actor_token", signActorToken(t, tj, testAgentClientID))
				f.Set("actor_token_type", oauthproto.TokenTypeIDToken)
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "access_token",
		},
		{
			name:   "id_token subject_token_type rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				token := tj.signToken(t, validClaims(), validExtraClaims())
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeIDToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "subject_token_type",
		},
		{
			name:   "invalid subject_token — bad JWT",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(_ *testing.T) url.Values {
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {"not-a-valid-jwt"},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "subject token is invalid",
		},
		{
			name:   "unsupported requested_token_type rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id_token")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "requested_token_type",
		},
		{
			name:   "delegation lifetime capped by subject token expiry",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				// Subject token expires in 5 minutes.
				claims := validClaims()
				claims.Expiry = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
				token := tj.signToken(t, claims, validExtraClaims())
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan: 15 * time.Minute, // Handler's max is 15 min, but subject expires in 5.
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()

				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok)

				expiry := sess.GetExpiresAt(oauth2.AccessToken)
				// The delegated token should expire within ~5 minutes, not 15.
				remaining := time.Until(expiry)
				assert.Less(t, remaining, 6*time.Minute,
					"delegated token lifetime should be capped by subject token expiry")
				assert.Greater(t, remaining, 4*time.Minute,
					"delegated token lifetime should be close to subject token remaining time")
			},
		},
		{
			name:       "wrong grant type returns ErrUnknownRequest",
			ctx:        func(_ *testing.T) context.Context { return context.Background() },
			client:     defaultClient,
			form:       func(t *testing.T) url.Values { t.Helper(); return defaultFormValues(t, tj) },
			grantTypes: oauth2.Arguments{"client_credentials"},
			lifespan:   15 * time.Minute,
			wantErr:    true,
			wantErrIs:  oauth2.ErrUnknownRequest,
		},
		{
			name: "requested scope not allowed by client",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Scopes = oauth2.Arguments{"openid"} // No "admin" scope.
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("scope", "admin")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidScope,
			hintContains: "scope",
		},
		{
			name: "scope escalation blocked by subject token",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Scopes = oauth2.Arguments{"openid", "profile", "admin"}
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				// Subject token has scope="openid" only.
				claims := validClaims()
				extra := validExtraClaims()
				extra["scope"] = "openid"
				token := tj.signToken(t, claims, extra)
				f := url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
				f.Set("scope", "admin") // Client has admin, but subject token doesn't.
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidScope,
			hintContains: "subject token",
		},
		{
			name:   "may_act claim authorizes this client",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["may_act"] = map[string]any{"sub": testAgentClientID}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				assert.Equal(t, "user-123", sess.JWTClaims.Subject)
				actClaim, exists := sess.JWTClaims.Extra["act"]
				require.True(t, exists, "act claim must be present")
				actMap, ok := actClaim.(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
			},
		},
		{
			name:   "may_act claim does not authorize this client",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["may_act"] = map[string]any{"sub": "different-agent"}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidGrant,
			hintContains: "does not authorize",
		},
		{
			name:   "may_act authorizes cross-client delegation",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["client_id"] = "original-client" // different from the authenticated client
				extra["may_act"] = map[string]any{"sub": testAgentClientID}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				assert.Equal(t, "user-123", sess.JWTClaims.Subject)
				actClaim, exists := sess.JWTClaims.Extra["act"]
				require.True(t, exists, "act claim must be present")
				actMap, ok := actClaim.(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
			},
		},
		{
			name:   "subject token with no may_act and no client_id rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := map[string]any{
					"name":  "Test User",
					"email": "test@example.com",
				}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidGrant,
			hintContains: "no verifiable client binding",
		},
		{
			name:   "subject token's own act claim is nested under the new act claim",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["act"] = map[string]any{"sub": "original-agent"}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				actClaim, exists := sess.JWTClaims.Extra["act"]
				require.True(t, exists, "act claim must be present")
				actMap, ok := actClaim.(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
				priorAct, ok := actMap["act"].(map[string]any)
				require.True(t, ok, "prior act claim should be nested under the new act claim")
				assert.Equal(t, "original-agent", priorAct["sub"])
			},
		},
		{
			// Regression test: a subject token's prior act claim can carry
			// non-identity claims (here "role") that we never validated and
			// did not mint. Re-signing them verbatim under ToolHive's own
			// key would present them as vouched-for. buildActClaim must
			// rebuild the nested act from iss/sub only (chainToAct) and drop
			// everything else.
			name:   "valid prior iss and sub hop is normalized without extras",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{
					"iss":  "https://prior-issuer.example.com",
					"sub":  "original-agent",
					"role": "admin",
				})
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				actMap, ok := sess.JWTClaims.Extra["act"].(map[string]any)
				require.True(t, ok, "act claim must be a map")
				priorAct, ok := actMap["act"].(map[string]any)
				require.True(t, ok, "prior act claim should be nested under the new act claim")
				assert.Equal(t, map[string]any{
					"iss": "https://prior-issuer.example.com",
					"sub": "original-agent",
				}, priorAct,
					"only iss/sub survive; the untrusted 'role' claim must not be re-signed")
			},
		},
		{
			name: "requested audience not allowed by client",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Audience = []string{"https://allowed.example.com"}
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("audience", "https://not-allowed.example.com")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    server.ErrInvalidTarget,
			hintContains: "not permitted to request audience",
		},
		{
			// The subject token is valid only for testIssuer, but the client is
			// registered for a second audience. Requesting that second audience
			// must be rejected: delegation cannot broaden the resource boundary.
			name: "audience escalation blocked by subject token",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Audience = []string{testIssuer, "https://other.example.com"}
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("audience", "https://other.example.com")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    server.ErrInvalidTarget,
			hintContains: "not covered by the subject token",
		},
		{
			// The subject token carries both audiences, so requesting one of them
			// is within the delegated boundary and must succeed.
			name: "audience within subject token granted",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Audience = []string{testIssuer, "https://other.example.com"}
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				claims := validClaims()
				claims.Audience = jwt.Audience{testIssuer, "https://other.example.com"}
				token := tj.signToken(t, claims, validExtraClaims())
				f := url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
				f.Set("audience", "https://other.example.com")
				return f
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				assert.Contains(t, req.GetGrantedAudience(), "https://other.example.com",
					"audience covered by the subject token should be granted")
			},
		},
		{
			name:   "valid resource parameter granted as audience",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("resource", testIssuer)
				return f
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				audiences := req.GetGrantedAudience()
				assert.Contains(t, audiences, testIssuer,
					"resource parameter should be granted as audience")
			},
		},
		{
			name:   "resource not in allowed audiences rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("resource", "https://evil.example.com")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			hintContains: "not permitted to request resource",
		},
		{
			name:   "multiple resource parameters rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Add("resource", testIssuer)
				f.Add("resource", "https://other.example.com")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			hintContains: "Multiple resource parameters",
		},
		{
			name:   "resource with invalid URI rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("resource", "not-a-uri")
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			hintContains: "absolute URI",
		},
		{
			// Server-wide allowedAudiences (set by newTestHandler to testIssuer)
			// permits testIssuer, but the client is not registered for it — the
			// per-client audience strategy must still reject the resource param.
			name: "resource not permitted for this client rejected",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Audience = []string{"https://other.example.com"}
				return c
			},
			form: func(t *testing.T) url.Values {
				t.Helper()
				f := defaultFormValues(t, tj)
				f.Set("resource", testIssuer)
				return f
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    server.ErrInvalidTarget,
			hintContains: "not permitted",
		},
		{
			name: "confidential client without token-exchange grant type rejected",
			ctx:  func(_ *testing.T) context.Context { return context.Background() },
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.GrantTypes = oauth2.Arguments{"client_credentials"}
				return c
			},
			form:         func(t *testing.T) url.Values { t.Helper(); return defaultFormValues(t, tj) },
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrUnauthorizedClient,
			hintContains: "not allowed to use authorization grant",
		},
		{
			name:   "delegation chain at max depth rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["act"] = nestedActChain(maxDelegationDepth)
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "too deep",
		},
		{
			name:   "delegation chain under max depth is nested",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["act"] = nestedActChain(maxDelegationDepth - 1)
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				actClaim, exists := sess.JWTClaims.Extra["act"]
				require.True(t, exists, "act claim must be present")
				actMap, ok := actClaim.(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
				assert.Equal(t, nestedActChain(maxDelegationDepth-1), actMap["act"],
					"the prior act chain should be nested unchanged under the new act claim")
			},
		},
		{
			// A single shallow hop can still blow the encoded-size cap if its
			// own iss/sub value is large, independent of maxDelegationDepth
			// (depth here is 1, far under the depth gate) — this exercises the
			// size gate on its own, not as a side effect of depth. The hop's
			// non-identity claims no longer count toward this: buildActClaim
			// rebuilds the prior chain from iss/sub only (see chainToAct), so
			// an oversized unrelated claim ("filler") would be stripped
			// before the size check and never trigger it.
			name:   "act claim exceeding encoded size cap rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["act"] = map[string]any{
					"sub": strings.Repeat("a", maxActClaimSize),
				}
				token := tj.signToken(t, validClaims(), extra)
				return url.Values{
					"grant_type":         {oauthproto.GrantTypeTokenExchange},
					"subject_token":      {token},
					"subject_token_type": {oauthproto.TokenTypeAccessToken},
				}
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "too large",
		},
		{
			// RFC 8693 Section 4.1 requires act to be a JSON object. Rejecting keeps
			// us from re-minting the violation. A non-object array or scalar reaches
			// the same parser branch, so the string case covers both.
			name:   "non-object act rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, "some-agent")
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "act_not_object",
		},
		{
			name:   "non-object nested act rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{"sub": "agent-0", "act": "agent-1"})
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "nested_act_not_object",
		},
		{
			// RFC 7519 Section 4.1.2 fixes sub as a string, so a hop carrying a
			// non-string sub is non-conformant even though the chain is an object.
			name:   "non-string sub in act hop rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{"sub": 42})
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "sub_not_string",
		},
		{
			// RFC 7519 Section 4.1.1 fixes iss as a string too. sub is kept valid
			// here to isolate the reason: the parser reports the first violation it
			// finds and checks iss before sub, so a hop with both would report only
			// iss_not_string and leave this branch unpinned.
			name:   "non-string iss in act hop rejected",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{"iss": 42, "sub": "agent-0"})
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "iss_not_string",
		},
		{
			// A JSON-null nested act ends the chain; it asserts no further
			// delegation and must not read as malformed. The rebuilt hop
			// carries no "act" key at all (see chainToAct) — an explicit
			// null and an absent key both mean "no further delegation", and
			// normalization does not need to preserve the distinction.
			name:   "null nested act is accepted and normalized to a single hop",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{"sub": "agent-0", "act": nil})
			},
			lifespan: 15 * time.Minute,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				actMap, ok := sess.JWTClaims.Extra["act"].(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
				assert.Equal(t, map[string]any{"sub": "agent-0"}, actMap["act"],
					"the prior act claim is rebuilt from iss/sub only, dropping the null act member")
			},
		},
		{
			// Tolerated by design: RFC 8693 Section 4.1 only requires an object, and
			// sub is conventional rather than mandatory, so an empty hop is
			// conformant. Pinned so a future tightening of the shared parser breaks
			// a test rather than a caller.
			name:   "empty outer act hop is rejected during issuance",
			ctx:    func(_ *testing.T) context.Context { return context.Background() },
			client: defaultClient,
			form: func(t *testing.T) url.Values {
				t.Helper()
				return actFormValues(t, tj, map[string]any{})
			},
			lifespan:     15 * time.Minute,
			wantErr:      true,
			wantErrIs:    oauth2.ErrInvalidRequest,
			hintContains: "empty actor",
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok, "session should be *session.Session")
				actMap, ok := sess.JWTClaims.Extra["act"].(map[string]any)
				require.True(t, ok, "act claim must be a map")
				assert.Equal(t, testAgentClientID, actMap["sub"])
				assert.Equal(t, map[string]any{}, actMap["act"])
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newTestHandler(t, tj, tt.lifespan)
			ctx := tt.ctx(t)
			client := tt.client()
			form := tt.form(t)

			req := newAccessRequest(t, client, form)

			// Override grant type if specified in the test case.
			if tt.grantTypes != nil {
				req.GrantTypes = tt.grantTypes
			}

			// Set requested scopes from the form if present.
			if scopeStr := form.Get("scope"); scopeStr != "" {
				req.SetRequestedScopes(oauth2.Arguments{scopeStr})
			}

			// Set requested audience from the form if present.
			if audStr := form.Get("audience"); audStr != "" {
				req.SetRequestedAudience(oauth2.Arguments{audStr})
			}

			err := h.HandleTokenEndpointRequest(ctx, req)

			if tt.wantErr {
				require.Error(t, err)
				if tt.wantErrIs != nil {
					assert.True(t, errors.Is(err, tt.wantErrIs),
						"expected error to match %v, got: %v", tt.wantErrIs.ErrorField, err)
				}
				if tt.hintContains != "" {
					var rfcErr *oauth2.RFC6749Error
					require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
					assert.Contains(t, rfcErr.Reason(), tt.hintContains,
						"fosite error hint should contain %q", tt.hintContains)
				}
				return
			}

			require.NoError(t, err)
			if tt.check != nil {
				tt.check(t, req)
			}
		})
	}
}

// newDetailsRegistry registers the "read" and "write" types on token exchange,
// both backed by hook.
func newDetailsRegistry(
	t *testing.T, hook func(authorizationdetails.Request) (authorizationdetails.Result, error),
) *authorizationdetails.Registry {
	t.Helper()

	grant := func(_ context.Context, req authorizationdetails.Request) (authorizationdetails.Result, error) {
		return hook(req)
	}
	grantTypes := []string{oauthproto.GrantTypeTokenExchange}
	registry, err := authorizationdetails.New(map[string]authorizationdetails.Type{
		"read":  {GrantTypes: grantTypes, Grant: grant},
		"write": {GrantTypes: grantTypes, Grant: grant},
	})
	require.NoError(t, err)
	return registry
}

func TestTokenExchangeHandler_AuthorizationDetails(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	const (
		oneEntry     = `{"type":"read","resource":"one"}`
		twoEntry     = `{"type":"write","resource":"two"}`
		threeEntry   = `{"type":"read","resource":"three"}`
		genericError = "The authorization_details parameter is invalid."
	)
	tests := []struct {
		name              string
		details           []string
		noRegistry        bool
		invalidSubject    bool
		publicClient      bool
		unregisteredGrant bool
		otherGrant        bool
		clientID          string
		requestedScope    string
		requestedAudience string
		clientAudience    []string
		hookEmpty         bool
		hookErr           error
		wantError         *oauth2.RFC6749Error
		wantOAuthError    string
		wantStatus        int
		wantDescription   string
		wantCalls         [][]string
		wantEntries       string
	}{
		{name: "nil registry ignores garbage", noRegistry: true, details: []string{"[{"}},
		{name: "nil registry ignores repeated values", noRegistry: true, details: []string{"[]", "[]"}},
		{name: "nil registry ignores unknown type", noRegistry: true, details: []string{`[{"type":"unknown"}]`}},
		{name: "absent"},
		{name: "single empty value", details: []string{""}},
		{name: "empty array", details: []string{"[]"}, wantEntries: "[]"},
		{
			name:            "repeated values",
			details:         []string{"[]", "[]"},
			wantOAuthError:  "invalid_request",
			wantDescription: "The authorization_details parameter must not be repeated.",
		},
		{
			name:            "two empty values",
			details:         []string{"", ""},
			wantOAuthError:  "invalid_request",
			wantStatus:      http.StatusBadRequest,
			wantDescription: "The authorization_details parameter must not be repeated.",
		},
		{
			name:            "empty value with a second value",
			details:         []string{"", "x"},
			wantOAuthError:  "invalid_request",
			wantStatus:      http.StatusBadRequest,
			wantDescription: "The authorization_details parameter must not be repeated.",
		},
		{
			name:            "malformed JSON is rejected before the subject token is checked",
			details:         []string{"[{"},
			invalidSubject:  true,
			wantOAuthError:  "invalid_authorization_details",
			wantDescription: genericError,
		},
		{
			name:            "unknown type",
			details:         []string{`[{"type":"unknown"}]`},
			wantOAuthError:  "invalid_authorization_details",
			wantDescription: genericError,
		},
		{
			name:        "each type's entries reach its hook in one call",
			details:     []string{`[` + oneEntry + `,` + twoEntry + `,` + threeEntry + `]`},
			wantCalls:   [][]string{{oneEntry, threeEntry}, {twoEntry}},
			wantEntries: `[` + oneEntry + `,` + threeEntry + `,` + twoEntry + `]`,
		},
		{
			name:            "typed invalid_request error maps to its code and reason",
			details:         []string{`[` + oneEntry + `]`},
			hookErr:         authorizationdetails.Error{Code: authorizationdetails.CodeInvalidRequest, Reason: "too_broad"},
			wantCalls:       [][]string{{oneEntry}},
			wantOAuthError:  "invalid_request",
			wantDescription: "too_broad",
		},
		{
			name:    "typed invalid_authorization_details error maps to its code and reason",
			details: []string{`[` + oneEntry + `]`},
			hookErr: authorizationdetails.Error{
				Code: authorizationdetails.CodeInvalidAuthorizationDetails, Reason: "unsupported_action",
			},
			wantCalls:       [][]string{{oneEntry}},
			wantOAuthError:  "invalid_authorization_details",
			wantDescription: "unsupported_action",
		},
		{
			name:            "untyped hook error maps to server_error without its text",
			details:         []string{`[` + oneEntry + `]`},
			hookErr:         errors.New("database password is hunter2"),
			wantCalls:       [][]string{{oneEntry}},
			wantOAuthError:  "server_error",
			wantDescription: "The authorization_details could not be processed.",
		},
		{
			name:            "empty hook result maps to server_error",
			details:         []string{`[` + oneEntry + `]`},
			hookEmpty:       true,
			wantCalls:       [][]string{{oneEntry}},
			wantOAuthError:  "server_error",
			wantDescription: "The authorization_details could not be processed.",
		},
		{
			name:           "hooks are not called when the subject token is invalid",
			details:        []string{`[` + oneEntry + `]`},
			invalidSubject: true,
			wantError:      oauth2.ErrInvalidRequest,
		},
		{
			name:      "hooks are not called when consent fails",
			details:   []string{`[` + oneEntry + `]`},
			clientID:  "different-client",
			wantError: oauth2.ErrInvalidGrant,
		},
		{
			name:           "hooks are not called when the scope is not allowed",
			details:        []string{`[` + oneEntry + `]`},
			requestedScope: "admin",
			wantError:      oauth2.ErrInvalidScope,
		},
		{
			name:              "hooks are not called when the audience escapes the subject token",
			details:           []string{`[` + oneEntry + `]`},
			clientAudience:    []string{testIssuer, "https://other.example.com"},
			requestedAudience: "https://other.example.com",
			wantError:         server.ErrInvalidTarget,
		},
		{
			name:         "public client check precedes details parsing",
			details:      []string{`[{`},
			publicClient: true,
			wantError:    oauth2.ErrInvalidGrant,
		},
		{
			name:              "client grant check precedes details parsing",
			details:           []string{`[{`},
			unregisteredGrant: true,
			wantError:         oauth2.ErrUnauthorizedClient,
		},
		{
			name:       "other grants do not parse authorization details",
			details:    []string{`[{`},
			otherGrant: true,
			wantError:  oauth2.ErrUnknownRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var calls [][]string
			registry := newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
				call := make([]string, len(req.Entries))
				for i, entry := range req.Entries {
					call[i] = string(entry)
				}
				calls = append(calls, call)
				switch {
				case tt.hookErr != nil:
					return authorizationdetails.Result{}, tt.hookErr
				case tt.hookEmpty:
					return authorizationdetails.Result{}, nil
				default:
					return authorizationdetails.Result{Entries: req.Entries}, nil
				}
			})

			h := newTestHandler(t, tj, 15*time.Minute)
			if !tt.noRegistry {
				h.authorizationDetailsRegistry = registry
			}
			form := defaultFormValues(t, tj)
			if tt.invalidSubject {
				form.Set("subject_token", "not-a-jwt")
			}
			if len(tt.details) > 0 {
				form["authorization_details"] = tt.details
			}
			before := form.Encode()
			client := defaultClient()
			if tt.publicClient {
				client.Public = true
			}
			if tt.unregisteredGrant {
				client.GrantTypes = nil
			}
			if tt.clientID != "" {
				client.ID = tt.clientID
			}
			if tt.clientAudience != nil {
				client.Audience = tt.clientAudience
			}
			req := newAccessRequest(t, client, form)
			if tt.otherGrant {
				req.GrantTypes = oauth2.Arguments{"client_credentials"}
			}
			if tt.requestedScope != "" {
				req.SetRequestedScopes(oauth2.Arguments{tt.requestedScope})
			}
			if tt.requestedAudience != "" {
				req.SetRequestedAudience(oauth2.Arguments{tt.requestedAudience})
			}

			err := h.HandleTokenEndpointRequest(context.Background(), req)
			switch {
			case tt.wantOAuthError != "":
				require.Error(t, err)
				var rfcErr *oauth2.RFC6749Error
				require.ErrorAs(t, err, &rfcErr)
				assert.Equal(t, tt.wantOAuthError, rfcErr.ErrorField)
				assert.Equal(t, tt.wantDescription, rfcErr.DescriptionField)
				if tt.wantStatus != 0 {
					assert.Equal(t, tt.wantStatus, rfcErr.CodeField)
				}
			case tt.wantError != nil:
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.wantError)
			default:
				require.NoError(t, err)
			}

			assert.Equal(t, tt.wantCalls, calls)
			if tt.wantEntries != "" {
				assert.Equal(t, tt.wantEntries, req.GetRequestForm().Get("authorization_details"),
					"the form must carry the granted JSON for the response")
			} else {
				assert.Equal(t, before, form.Encode(), "the request form must be left as submitted")
			}
		})
	}
}

//nolint:paralleltest // slog.SetDefault is process-wide, so this test cannot run in parallel.
func TestTokenExchangeHandler_AuthorizationDetailsHookErrorTextNotLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	tj := newTestJWKS(t)
	h := newTestHandler(t, tj, 15*time.Minute)
	h.authorizationDetailsRegistry = newDetailsRegistry(t, func(authorizationdetails.Request) (authorizationdetails.Result, error) {
		return authorizationdetails.Result{}, errors.New("database password is hunter2")
	})
	form := defaultFormValues(t, tj)
	form.Set("authorization_details", `[{"type":"read"}]`)
	req := newAccessRequest(t, defaultClient(), form)

	err := h.HandleTokenEndpointRequest(context.Background(), req)

	var rfcErr *oauth2.RFC6749Error
	require.ErrorAs(t, err, &rfcErr)
	assert.Equal(t, "server_error", rfcErr.ErrorField)
	assert.Contains(t, buf.String(), "authorization_details rejected", "the rejection is still logged")
	assert.NotContains(t, buf.String(), "hunter2", "a hook's error text must not be logged at any level")
}

func TestTokenExchangeHandler_AuthorizationDetailsRequest(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	const entry = `{"type":"read"}`
	tests := []struct {
		name               string
		external           bool
		actorSubject       string
		spiffeID           string
		requestedTokenType string
		subjectScope       string
		requestedScope     string
		wantActor          string
		wantActorPresent   bool
		wantTokenType      string
		wantScopes         []string
		wantSubject        authorizationdetails.Subject
		wantClaims         map[string]any
	}{
		{
			name:      "self-issued subject without an actor token",
			wantActor: testAgentClientID,
			wantSubject: authorizationdetails.Subject{
				Issuer: testIssuer, Subject: "user-123", ClientID: testAgentClientID,
				JWTID: "jti-abc-123", Audience: []string{testIssuer},
			},
			wantClaims: map[string]any{"sub": "user-123", "tsid": "session-xyz", "email": "test@example.com"},
		},
		{
			name:             "actor token names the caller",
			actorSubject:     testAgentClientID,
			wantActor:        testAgentClientID,
			wantActorPresent: true,
			wantSubject: authorizationdetails.Subject{
				Issuer: testIssuer, Subject: "user-123", ClientID: testAgentClientID,
				JWTID: "jti-abc-123", Audience: []string{testIssuer},
			},
			wantClaims: map[string]any{"tsid": "session-xyz"},
		},
		{
			name:               "requested token type and scopes",
			requestedTokenType: oauthproto.TokenTypeAccessToken,
			subjectScope:       "openid profile",
			requestedScope:     "openid",
			wantActor:          testAgentClientID,
			wantTokenType:      oauthproto.TokenTypeAccessToken,
			wantScopes:         []string{"openid"},
			wantSubject: authorizationdetails.Subject{
				Issuer: testIssuer, Subject: "user-123", ClientID: testAgentClientID,
				JWTID: "jti-abc-123", Audience: []string{testIssuer},
			},
			wantClaims: map[string]any{"scope": "openid profile"},
		},
		{
			name:      "subject validated through a trusted issuer",
			external:  true,
			wantActor: testAgentClientID,
			wantSubject: authorizationdetails.Subject{
				Issuer: testExternalIssuer, Subject: "ext-user-456",
				JWTID: "jti-ext-789", Audience: []string{testExternalAudience, testIssuer}, External: true,
			},
			wantClaims: map[string]any{"azp": "trusted-app"},
		},
		{
			name:      "SPIFFE client without an actor token acts as its SPIFFE ID",
			spiffeID:  "spiffe://example.org/ns/default/agent-a",
			wantActor: "spiffe://example.org/ns/default/agent-a",
			wantSubject: authorizationdetails.Subject{
				Issuer: testIssuer, Subject: "spiffe://example.org/ns/default/agent-a", ClientID: testAgentClientID,
				JWTID: "jti-abc-123", Audience: []string{testIssuer},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got []authorizationdetails.Request
			registry := newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
				got = append(got, req)
				return authorizationdetails.Result{Entries: req.Entries}, nil
			})

			var h *Handler
			form := defaultFormValues(t, selfJWKS)
			if tt.external {
				externalJWKS := newTestJWKS(t)
				jwksServer := startJWKSServer(t, externalJWKS)
				h = newTestHandlerWithValidator(newMultiValidator(t, selfJWKS, []TrustedIssuer{{
					IssuerURL:              testExternalIssuer,
					ExpectedAudience:       testExternalAudience,
					JWKSURL:                jwksServer.URL + "/jwks",
					ActorMatcher:           `claims.azp == "trusted-app"`,
					AllowedDelegateClients: []string{testAgentClientID},
				}}))
				claims := externalClaims()
				claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
				form.Set("subject_token", externalJWKS.signToken(t, claims, map[string]any{"azp": "trusted-app"}))
			} else {
				h = newTestHandler(t, selfJWKS, 15*time.Minute)
				if tt.spiffeID != "" {
					claims := validClaims()
					claims.Subject = tt.spiffeID
					form.Set("subject_token", selfJWKS.signToken(t, claims, validExtraClaims()))
					form.Set("resource", testIssuer)
				}
				if tt.subjectScope != "" {
					extra := validExtraClaims()
					extra["scope"] = tt.subjectScope
					form.Set("subject_token", selfJWKS.signToken(t, validClaims(), extra))
				}
			}
			h.authorizationDetailsRegistry = registry

			form.Set("authorization_details", "["+entry+"]")
			if tt.actorSubject != "" {
				form.Set("actor_token", signActorToken(t, selfJWKS, tt.actorSubject))
				form.Set("actor_token_type", oauthproto.TokenTypeJWT)
			}
			if tt.requestedTokenType != "" {
				form.Set("requested_token_type", tt.requestedTokenType)
			}
			var client oauth2.Client = defaultClient()
			if tt.spiffeID != "" {
				client = spiffetest.AuthenticatedClient(t,
					spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(tt.spiffeID),
					spiffetest.WithResources(testIssuer))
			}
			req := newAccessRequest(t, client, form)
			if tt.requestedScope != "" {
				req.SetRequestedScopes(oauth2.Arguments{tt.requestedScope})
			}

			require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))
			require.Len(t, got, 1)
			r := got[0]

			assert.Equal(t, []json.RawMessage{json.RawMessage(entry)}, r.Entries)
			assert.Equal(t, oauthproto.GrantTypeTokenExchange, r.GrantType)
			assert.Equal(t, testAgentClientID, r.ClientID)
			require.NotNil(t, r.Exchange, "token exchange sets the exchange part")
			assert.Nil(t, r.Redemption, "token exchange leaves the redemption part nil")
			assert.Equal(t, tt.wantActor, r.Exchange.Actor)
			assert.Equal(t, tt.wantActorPresent, r.Exchange.ActorTokenPresent)
			assert.Equal(t, tt.wantTokenType, r.Exchange.RequestedTokenType)
			assert.ElementsMatch(t, tt.wantScopes, r.Exchange.RequestedScopes)
			assert.Equal(t, []string{testIssuer}, r.GrantedAudience)

			assert.Equal(t, tt.wantSubject.Issuer, r.Subject.Issuer)
			assert.Equal(t, tt.wantSubject.Subject, r.Subject.Subject)
			assert.Equal(t, tt.wantSubject.ClientID, r.Subject.ClientID)
			assert.Equal(t, tt.wantSubject.JWTID, r.Subject.JWTID)
			assert.Equal(t, tt.wantSubject.Audience, r.Subject.Audience)
			assert.Equal(t, tt.wantSubject.External, r.Subject.External)
			assert.WithinDuration(t, time.Now(), r.Subject.IssuedAt, time.Minute)
			assert.WithinDuration(t, time.Now().Add(time.Hour), r.Subject.Expiry, time.Minute)
			for key, want := range tt.wantClaims {
				assert.Equal(t, want, r.Subject.Claims[key], "claim %q", key)
			}
		})
	}
}

func TestDeepCopyClaims(t *testing.T) {
	t.Parallel()

	newSource := func() map[string]any {
		return map[string]any{
			"sub":    "user-123",
			"nested": map[string]any{"inner": map[string]any{"k": "v"}, "list": []any{"a", "b"}},
			"groups": []any{"g1", map[string]any{"name": "g2"}},
		}
	}

	tests := []struct {
		name   string
		source map[string]any
		mutate func(copied map[string]any)
	}{
		{
			name:   "top-level key",
			source: newSource(),
			mutate: func(c map[string]any) { c["sub"] = "changed"; c["added"] = true },
		},
		{
			name:   "nested map",
			source: newSource(),
			mutate: func(c map[string]any) {
				c["nested"].(map[string]any)["inner"].(map[string]any)["k"] = "changed"
			},
		},
		{
			name:   "slice inside nested map",
			source: newSource(),
			mutate: func(c map[string]any) { c["nested"].(map[string]any)["list"].([]any)[0] = "changed" },
		},
		{
			name:   "map inside slice",
			source: newSource(),
			mutate: func(c map[string]any) { c["groups"].([]any)[1].(map[string]any)["name"] = "changed" },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			copied := deepCopyClaims(tt.source)
			require.Equal(t, newSource(), copied, "the copy starts equal to the source")

			tt.mutate(copied)
			assert.Equal(t, newSource(), tt.source, "mutating the copy must not change the source")
		})
	}

	t.Run("nil stays nil", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, deepCopyClaims(nil))
	})
}

// TestTokenExchangeHandler_DelegateClientDepthCap exercises the self-issued
// delegate-client relaxation end to end: a token originally issued to
// delegate D1 is re-exchanged by a different configured delegate D2. The
// consent check (TestCheckDelegationConsent) accepts this on its own, but
// the resulting delegation chain remains subject to buildActClaim's
// maxDelegationDepth gate exactly as it would for any other re-exchange.
func TestTokenExchangeHandler_DelegateClientDepthCap(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	const d1ClientID = "delegate-d1"

	newHandler := func(t *testing.T) *Handler {
		t.Helper()
		h := newTestHandler(t, tj, 15*time.Minute)
		h.configuredDelegateClients = []string{testAgentClientID}
		return h
	}

	// tokenFromD1 builds a self-issued subject token whose client_id is D1
	// (not the acting client, testAgentClientID/"D2"), carrying a prior act
	// chain of the given depth.
	tokenFromD1 := func(t *testing.T, depth int) string {
		t.Helper()
		extra := validExtraClaims()
		extra["client_id"] = d1ClientID
		if depth > 0 {
			extra["act"] = nestedActChain(depth)
		}
		return tj.signToken(t, validClaims(), extra)
	}

	t.Run("re-exchange under max depth is accepted and nested", func(t *testing.T) {
		t.Parallel()
		h := newHandler(t)
		form := url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {tokenFromD1(t, maxDelegationDepth-1)},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
		}
		req := newAccessRequest(t, defaultClient(), form)

		err := h.HandleTokenEndpointRequest(context.Background(), req)
		require.NoError(t, err)

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		actMap, ok := sess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		assert.Equal(t, testAgentClientID, actMap["sub"], "the acting delegate D2, not D1, is the outermost actor")
		assert.Equal(t, nestedActChain(maxDelegationDepth-1), actMap["act"],
			"D1's prior act chain must be nested unchanged under D2's new act claim")
	})

	t.Run("re-exchange at max depth is rejected", func(t *testing.T) {
		t.Parallel()
		h := newHandler(t)
		form := url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {tokenFromD1(t, maxDelegationDepth)},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
		}
		req := newAccessRequest(t, defaultClient(), form)

		err := h.HandleTokenEndpointRequest(context.Background(), req)
		require.Error(t, err)
		assert.True(t, errors.Is(err, oauth2.ErrInvalidRequest))
		var rfcErr *oauth2.RFC6749Error
		require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
		assert.Contains(t, rfcErr.Reason(), "too deep")
	})
}

func TestTokenExchangeHandler_DefaultAudience(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)

	tests := []struct {
		name             string
		allowedAudiences []string
		client           func() *oauth2.DefaultClient // defaults to defaultClient if nil
		wantErr          bool
		hintContains     string // defaults to "unambiguous default audience" if empty
		wantAudience     string
	}{
		{
			name:             "single allowed audience defaults when none requested",
			allowedAudiences: []string{testIssuer},
			wantAudience:     testIssuer,
		},
		{
			name:             "no allowed audiences configured rejects the request",
			allowedAudiences: nil,
			wantErr:          true,
		},
		{
			name:             "multiple allowed audiences rejects the ambiguous request",
			allowedAudiences: []string{testIssuer, "https://other.example.com"},
			wantErr:          true,
		},
		{
			// The sole configured audience is unambiguous server-wide, but the
			// client is not registered for it — the per-client check must still
			// reject rather than silently granting an unregistered audience.
			name:             "default audience not permitted for this client rejected",
			allowedAudiences: []string{testIssuer},
			client: func() *oauth2.DefaultClient {
				c := defaultClient()
				c.Audience = []string{"https://other.example.com"}
				return c
			},
			wantErr:      true,
			hintContains: "not permitted to request a token for the default audience",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// newTestHandler wires the subject-token validator's allowed
			// audiences to testIssuer regardless of tt.allowedAudiences —
			// that governs the subject token's own "aud" claim, a separate
			// concern from the delegated token's audience under test here.
			h := newTestHandler(t, tj, 15*time.Minute)
			h.allowedAudiences = tt.allowedAudiences

			client := defaultClient
			if tt.client != nil {
				client = tt.client
			}
			req := newAccessRequest(t, client(), defaultFormValues(t, tj))
			err := h.HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantErr {
				require.Error(t, err)
				var rfcErr *oauth2.RFC6749Error
				require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
				hintContains := tt.hintContains
				if hintContains == "" {
					hintContains = "unambiguous default audience"
				}
				assert.Contains(t, rfcErr.Reason(), hintContains)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, req.GetGrantedAudience(), tt.wantAudience)
		})
	}
}

// TestTokenExchangeHandler_AudienceRefusalErrorCode pins the error code returned when
// a requested audience is refused. RFC 8693 §2.2.2 says invalid_target SHOULD be used
// when the server is unwilling to issue a token for the requested resource or audience,
// so the "audience" and "resource" parameters must report the same code. A request that
// names no target and fails on the server-chosen default audience, or whose audience is
// not a parseable URI, is a malformed request and stays invalid_request.
func TestTokenExchangeHandler_AudienceRefusalErrorCode(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)

	tests := []struct {
		name             string
		allowedAudiences []string
		clientAudience   []string
		requestedAud     []string
		resource         string
		wantCode         string
		wantHint         string
	}{
		{
			name:             "audience outside the client's audiences is invalid_target",
			allowedAudiences: []string{testIssuer},
			clientAudience:   []string{"https://allowed.example.com"},
			requestedAud:     []string{"https://not-allowed.example.com"},
			wantCode:         "invalid_target",
			wantHint:         `The client is not permitted to request audience "https://not-allowed.example.com"`,
		},
		{
			name:             "second of two audiences outside the client's audiences names that audience",
			allowedAudiences: []string{testIssuer},
			clientAudience:   []string{testIssuer},
			requestedAud:     []string{testIssuer, "https://not-allowed.example.com"},
			wantCode:         "invalid_target",
			wantHint:         `"https://not-allowed.example.com"`,
		},
		{
			name:             "resource outside the client's audiences is invalid_target",
			allowedAudiences: []string{testIssuer, "https://other.example.com"},
			clientAudience:   []string{testIssuer},
			resource:         "https://other.example.com",
			wantCode:         "invalid_target",
			wantHint:         "The client is not permitted to request resource",
		},
		{
			name:             "unparsable audience stays invalid_request",
			allowedAudiences: []string{testIssuer},
			clientAudience:   []string{testIssuer},
			requestedAud:     []string{"https://exa mple.com/%zz"},
			wantCode:         "invalid_request",
		},
		{
			// No target was requested; the server picked the default audience and the
			// client is not registered for it. The client's fix is to send an explicit
			// parameter, so this stays a missing-parameter invalid_request.
			name:             "default audience refused for the client stays invalid_request",
			allowedAudiences: []string{testIssuer},
			clientAudience:   []string{"https://other.example.com"},
			wantCode:         "invalid_request",
			wantHint:         "an explicit 'resource' or 'audience' parameter is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newTestHandler(t, tj, 15*time.Minute)
			h.allowedAudiences = tt.allowedAudiences

			client := defaultClient()
			client.Audience = tt.clientAudience
			form := defaultFormValues(t, tj)
			if tt.resource != "" {
				form.Set("resource", tt.resource)
			}
			req := newAccessRequest(t, client, form)
			if len(tt.requestedAud) > 0 {
				req.SetRequestedAudience(oauth2.Arguments(tt.requestedAud))
			}

			err := h.HandleTokenEndpointRequest(context.Background(), req)
			require.Error(t, err)
			var rfcErr *oauth2.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, tt.wantCode, rfcErr.ErrorField)
			assert.Equal(t, http.StatusBadRequest, rfcErr.CodeField)
			assert.Contains(t, rfcErr.Reason(), tt.wantHint)
		})
	}
}

func TestCheckDelegationConsent(t *testing.T) {
	t.Parallel()

	const actorID = testAgentClientID

	tests := []struct {
		name   string
		claims *ValidatedClaims
		// clientID/actorSub default to actorID when unset, reproducing the
		// pre-split behavior for every case that doesn't care about the
		// distinction. Set both explicitly, to different values, for cases
		// that test the clientID/actorSub split itself.
		clientID           string
		actorSub           string
		spiffeID           string // verified SPIFFE ID of the caller; empty for a non-SPIFFE client
		configuredDelegate bool   // defaults to false, reproducing pre-delegate-exception behavior
		wantErr            bool
		errContains        string
	}{
		{
			name:   "may_act matching actorID accepted",
			claims: &ValidatedClaims{MayAct: &MayActClaim{Sub: actorID}},
		},
		{
			name:        "may_act not matching actorID rejected",
			claims:      &ValidatedClaims{MayAct: &MayActClaim{Sub: "different-agent"}},
			wantErr:     true,
			errContains: "does not authorize",
		},
		{
			// #5989 fix: AllowedDelegateClients must be enforced on the
			// may_act path too, not only ExternalActor's — an issuer that
			// can emit may_act but has no AllowedActors-equivalent consent
			// path (Entra, Okta) would otherwise have no per-client
			// containment at all. ExternalIssuer must be set for this check
			// to apply at all — see checkDelegationConsent's doc comment for
			// why a self-issued may_act (ExternalIssuer == "") skips it.
			name: "may_act matching actorID, actorID in AllowedDelegateClients accepted",
			claims: &ValidatedClaims{
				MayAct:                 &MayActClaim{Sub: actorID},
				ExternalIssuer:         "https://idp.example.com",
				AllowedDelegateClients: []string{"some-other-client", actorID},
			},
		},
		{
			name: "may_act matching actorID, actorID not in AllowedDelegateClients rejected",
			claims: &ValidatedClaims{
				MayAct:                 &MayActClaim{Sub: actorID},
				ExternalIssuer:         "https://idp.example.com",
				AllowedDelegateClients: []string{"some-other-client"},
			},
			wantErr:     true,
			errContains: "not authorized to exchange subject tokens",
		},
		{
			// A self-issued may_act (ExternalIssuer unset) has no
			// AllowedDelegateClients equivalent, so an empty/absent value
			// here must not reject it — unlike the external-issuer case
			// below, where the same emptiness is a hard rejection.
			name: "may_act matching actorID, ExternalIssuer unset, AllowedDelegateClients not enforced",
			claims: &ValidatedClaims{
				MayAct: &MayActClaim{Sub: actorID},
			},
		},
		{
			name: "matcher-only authorization, actorID in AllowedDelegateClients accepted",
			claims: &ValidatedClaims{
				ExternalActorAuthorized: true,
				AllowedDelegateClients:  []string{actorID},
			},
		},
		{
			name: "ExternalActor set, actorID in wildcard AllowedDelegateClients accepted",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				AllowedDelegateClients:  []string{anyDelegateClient},
			},
		},
		{
			// Guards the switch ordering in checkDelegationConsent: the
			// ExternalActorAuthorized case must be checked before the
			// client_id cases, so a populated (and mismatched) ClientID must
			// not cause rejection when the external actor is already
			// authorized.
			name: "ExternalActor set with a differing ClientID still accepted",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				ClientID:                "some-other-client",
				AllowedDelegateClients:  []string{anyDelegateClient},
			},
		},
		{
			// may_act must keep winning even when ExternalActor is also set
			// (the external validator only sets ExternalActor when MayAct is
			// nil, but checkDelegationConsent's own ordering must not depend
			// on that invariant holding).
			name: "ExternalActor set but MayAct mismatched is rejected",
			claims: &ValidatedClaims{
				ExternalActor: "ext-agent",
				MayAct:        &MayActClaim{Sub: "different-agent"},
			},
			wantErr:     true,
			errContains: "does not authorize",
		},
		{
			// #5989 hardening: AllowedDelegateClients is now required at
			// construction (validateTrustedIssuer), so nil/empty must be
			// rejected at runtime too, not treated as "any client" — this
			// pins the fail-closed default this PR introduces.
			name: "ExternalActor set, nil AllowedDelegateClients rejected",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				// AllowedDelegateClients intentionally nil.
			},
			wantErr:     true,
			errContains: "not authorized to exchange subject tokens",
		},
		{
			name: "ExternalActor set, actorID in AllowedDelegateClients accepted",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				AllowedDelegateClients:  []string{"some-other-client", actorID},
			},
		},
		{
			name: "ExternalActor set, actorID not in AllowedDelegateClients rejected",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				AllowedDelegateClients:  []string{"some-other-client"},
			},
			wantErr:     true,
			errContains: "not authorized to exchange subject tokens",
		},
		{
			name:   "client_id matching actorID accepted",
			claims: &ValidatedClaims{ClientID: actorID},
		},
		{
			name:        "client_id not matching actorID rejected",
			claims:      &ValidatedClaims{ClientID: "different-client"},
			wantErr:     true,
			errContains: "different client",
		},
		{
			name:        "no may_act, no ExternalActor, no client_id rejected",
			claims:      &ValidatedClaims{},
			wantErr:     true,
			errContains: "no verifiable client binding",
		},
		{
			// The core new behavior: a configured delegate client presenting a
			// self-issued token issued to a different client_id is accepted,
			// where a non-delegate client (the case above) would be rejected.
			name:               "configured delegate, self-issued token issued to a different client accepted",
			claims:             &ValidatedClaims{ClientID: "different-client"},
			configuredDelegate: true,
		},
		{
			// Regression guard, not an e2e-reachable scenario: in production no
			// non-delegate client can actually reach this code path at all,
			// since DCR/CIMD-registered clients can never hold the
			// token-exchange grant (only statically-configured delegate
			// clients do). This pins that a hand-built client without
			// configuredDelegate set still gets the pre-existing rejection.
			name:        "non-delegate client, self-issued token issued to a different client still rejected",
			claims:      &ValidatedClaims{ClientID: "different-client"},
			wantErr:     true,
			errContains: "different client",
		},
		{
			// may_act is checked first and is unaffected by the delegate
			// exception: a self-issued may_act naming a different client than
			// the configured delegate is still rejected for that delegate.
			name:               "configured delegate, self-issued may_act naming a different client still rejected",
			claims:             &ValidatedClaims{MayAct: &MayActClaim{Sub: "different-agent"}},
			configuredDelegate: true,
			wantErr:            true,
			errContains:        "does not authorize",
		},
		{
			// The "no verifiable client binding" case is untouched by the
			// delegate exception: a configured delegate still cannot exchange
			// a self-issued token that carries no client_id at all.
			name:               "configured delegate, self-issued token with no client_id still rejected",
			claims:             &ValidatedClaims{},
			configuredDelegate: true,
			wantErr:            true,
			errContains:        "no verifiable client binding",
		},
		{
			// Proves the ExternalIssuer=="" guard actually gates the
			// relaxation, not just that it's logically supposed to: a
			// configured delegate presenting an EXTERNALLY-issued token with a
			// mismatched client_id is still rejected by case 3 as before.
			name: "configured delegate, externally-issued token with mismatched client_id still rejected",
			claims: &ValidatedClaims{
				ClientID:       "different-client",
				ExternalIssuer: "https://idp.example.com",
			},
			configuredDelegate: true,
			wantErr:            true,
			errContains:        "different client",
		},
		{
			// The clientID/actorSub split: may_act.sub binds to the acting
			// party (actorSub, a SPIFFE client's workload), not the
			// authenticated client (clientID).
			name:     "may_act matching actorSub, differing from clientID, accepted",
			claims:   &ValidatedClaims{MayAct: &MayActClaim{Sub: "distinct-actor"}},
			clientID: "the-authenticated-client",
			actorSub: "distinct-actor",
			spiffeID: "distinct-actor",
		},
		{
			// The clientID/actorSub split, external-issuer path:
			// AllowedDelegateClients binds to the authenticated client
			// (clientID), not the acting party — an actor identity that
			// happens to collide with an allowlisted client must not grant
			// access on its own.
			name: "ExternalActor set, actorSub in AllowedDelegateClients but clientID is not rejected",
			claims: &ValidatedClaims{
				ExternalActor:           "ext-agent",
				ExternalActorAuthorized: true,
				AllowedDelegateClients:  []string{"distinct-actor"},
			},
			clientID:    "the-authenticated-client",
			actorSub:    "distinct-actor",
			wantErr:     true,
			errContains: "not authorized to exchange subject tokens",
		},
		{
			// The clientID/actorSub split, client_id-binding fallback: the
			// subject token's client_id must match the authenticated client
			// (clientID), not the acting party (actorSub).
			name:        "client_id matching actorSub but not clientID rejected",
			claims:      &ValidatedClaims{ClientID: "distinct-actor"},
			clientID:    "the-authenticated-client",
			actorSub:    "distinct-actor",
			wantErr:     true,
			errContains: "different client",
		},
		{
			name:     "SPIFFE client exchanging a token whose sub is its SPIFFE ID accepted",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "spiffe://example.org/ns/default/agent-a"},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name:     "SPIFFE client exchanging a sibling workload's token rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "spiffe://example.org/ns/default/agent-a"},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-b",
			spiffeID: "spiffe://example.org/ns/default/agent-b",
			wantErr:  true, errContains: "different workload",
		},
		{
			name:     "SPIFFE client with token sub=user act.sub=client ID rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": map[string]any{"sub": "wildcard-client"}}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
			wantErr:  true, errContains: "different workload",
		},
		{
			name:     "SPIFFE client with outermost act.sub equal to its SPIFFE ID accepted",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": map[string]any{"sub": "spiffe://example.org/ns/default/agent-a"}}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name:     "outermost act.sub equal to caller accepted even when nested act names a sibling",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": map[string]any{"sub": "spiffe://example.org/ns/default/agent-a", "act": map[string]any{"sub": "spiffe://example.org/ns/default/agent-b"}}}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name:     "outermost act.sub naming a sibling rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": map[string]any{"sub": "spiffe://example.org/ns/default/agent-b"}}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
			wantErr:  true, errContains: "different workload",
		},
		{
			name:     "caller named only in a nested act is rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": map[string]any{"sub": "wildcard-client", "act": map[string]any{"sub": "spiffe://example.org/ns/default/agent-a"}}}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
			wantErr:  true, errContains: "different workload",
		},
		{
			name:     "malformed act rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", Extra: map[string]any{"act": "not-an-object"}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
			wantErr:  true, errContains: "different workload",
		},
		{
			name:     "may_act naming the client ID accepted for a SPIFFE caller",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", MayAct: &MayActClaim{Sub: "wildcard-client"}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name:     "may_act naming the caller SPIFFE ID accepted",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", MayAct: &MayActClaim{Sub: "spiffe://example.org/ns/default/agent-a"}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name:     "may_act naming a sibling SPIFFE ID rejected",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", MayAct: &MayActClaim{Sub: "spiffe://example.org/ns/default/agent-b"}},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID:    "spiffe://example.org/ns/default/agent-a",
			wantErr:     true,
			errContains: "does not authorize this client",
		},
		{
			name:     "may_act naming the client ID rejected for a non-SPIFFE caller with a different actorSub",
			claims:   &ValidatedClaims{ClientID: "wildcard-client", Subject: "user-1", MayAct: &MayActClaim{Sub: "wildcard-client"}},
			clientID: "wildcard-client", actorSub: "other-actor",
			wantErr:     true,
			errContains: "does not authorize this client",
		},
		{
			name: "SPIFFE client with an external issuer token is unaffected",
			claims: &ValidatedClaims{
				ClientID: "wildcard-client", Subject: "ext-user", ExternalIssuer: "https://idp.example.com",
			},
			clientID: "wildcard-client", actorSub: "spiffe://example.org/ns/default/agent-a",
			spiffeID: "spiffe://example.org/ns/default/agent-a",
		},
		{
			name: "non-SPIFFE client with another subject is unaffected",
			claims: &ValidatedClaims{
				ClientID: "wildcard-client", Subject: "spiffe://example.org/ns/default/agent-a",
			},
			clientID: "wildcard-client", actorSub: "wildcard-client",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			clientID, actorSub := tt.clientID, tt.actorSub
			if clientID == "" {
				clientID = actorID
			}
			if actorSub == "" {
				actorSub = actorID
			}
			err := checkDelegationConsent(tt.claims, clientID, actorSub, tt.spiffeID, tt.configuredDelegate)
			if tt.wantErr {
				require.Error(t, err)
				var rfcErr *oauth2.RFC6749Error
				require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
				assert.Contains(t, rfcErr.Reason(), tt.errContains)
				return
			}
			require.NoError(t, err)
		})
	}
}

// newTestHandlerWithValidator creates a Handler wired to a caller-provided
// validator, for tests that need external-issuer delegation coverage that
// newTestHandler's self-issued-only validator cannot produce.
func newTestHandlerWithValidator(validator SubjectTokenValidator) *Handler {
	return &Handler{
		validator:          validator,
		issuer:             testIssuer,
		delegationLifespan: 15 * time.Minute,
		allowedAudiences:   []string{testIssuer},
		config: &mockConfig{
			scopeStrategy:    oauth2.ExactScopeStrategy,
			audienceStrategy: oauth2.PrefixResourceStrategy,
		},
	}
}

func TestTokenExchangeHandler_ActorMatcherDelegationConsent(t *testing.T) {
	t.Parallel()

	selfJWKS := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)
	validator := newMultiValidator(t, selfJWKS, []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		ActorMatcher:           `claims.azp == "trusted-app"`,
		AllowedDelegateClients: []string{testAgentClientID},
	}})
	handler := newTestHandlerWithValidator(validator)

	claims := externalClaims()
	claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
	subjectToken := externalJWKS.signToken(t, claims, map[string]any{"azp": "trusted-app"})

	tests := []struct {
		name    string
		client  oauth2.Client
		wantErr bool
	}{
		{
			name:   "matching client is authorized",
			client: defaultClient(),
		},
		{
			name: "client absent from AllowedDelegateClients is rejected",
			client: func() oauth2.Client {
				client := defaultClient()
				client.ID = "different-toolhive-client"
				return client
			}(),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := newAccessRequest(t, tt.client, url.Values{
				"grant_type":         {oauthproto.GrantTypeTokenExchange},
				"subject_token":      {subjectToken},
				"subject_token_type": {oauthproto.TokenTypeAccessToken},
			})

			err := handler.HandleTokenEndpointRequest(context.Background(), req)
			if tt.wantErr {
				require.Error(t, err)
				var rfcErr *oauth2.RFC6749Error
				require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
				assert.Contains(t, rfcErr.Reason(), "not authorized to exchange subject tokens")
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestTokenExchangeHandler_ActChainProvenance covers the act-chain shape that
// HandleTokenEndpointRequest builds, for the case a token exchange terminates
// on (ValidatedClaims.ExternalActor set) that TestTokenExchangeHandler_
// HandleTokenEndpointRequest's self-issued-only table cannot exercise.
func TestTokenExchangeHandler_ActChainProvenance(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)
	externalJWKS := newTestJWKS(t)
	jwksServer := startJWKSServer(t, externalJWKS)

	trustedIssuers := []TrustedIssuer{{
		IssuerURL:              testExternalIssuer,
		ExpectedAudience:       testExternalAudience,
		JWKSURL:                jwksServer.URL + "/jwks",
		AllowedActors:          []string{"ext-agent"},
		AllowedDelegateClients: []string{testAgentClientID},
		AllowMayAct:            true,
	}}
	multiValidator := newMultiValidator(t, tj, trustedIssuers)

	// externalToken signs a subject token from the trusted external issuer
	// with an allowlisted actor (so ExternalActor is set) and an optional
	// prior act chain. The audience includes testIssuer alongside the
	// issuer's required ExpectedAudience so the delegated token's
	// default-audience grant (testIssuer) stays covered by the subject
	// token's own audience (ensureAudienceSubsetOfSubject).
	externalToken := func(t *testing.T, priorAct any) string {
		t.Helper()
		claims := externalClaims()
		claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
		extra := map[string]any{"azp": "ext-agent"}
		if priorAct != nil {
			extra["act"] = priorAct
		}
		return externalJWKS.signToken(t, claims, extra)
	}

	requestWith := func(t *testing.T, h *Handler, token string) (*oauth2.AccessRequest, error) {
		t.Helper()
		form := url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {token},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
		}
		req := newAccessRequest(t, defaultClient(), form)
		return req, h.HandleTokenEndpointRequest(context.Background(), req)
	}

	t.Run("external delegation nests actor and issuer under the client's act entry", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		req, err := requestWith(t, h, externalToken(t, nil))
		require.NoError(t, err)

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		assert.Equal(t, testExternalIssuer+"#"+"ext-user-456", sess.JWTClaims.Subject,
			"external subject must be qualified with the issuer URL, not copied verbatim")
		act, ok := sess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		assert.Equal(t, testAgentClientID, act["sub"], "outermost act.sub is always the ToolHive client")
		assert.Equal(t, testIssuer, act["iss"], "outermost act.iss is always this server's own issuer")

		nested, ok := act["act"].(map[string]any)
		require.True(t, ok, "external actor/issuer must be nested under act.act")
		assert.Equal(t, "ext-agent", nested["sub"])
		assert.Equal(t, testExternalIssuer, nested["iss"])
		assert.Nil(t, nested["act"], "no prior chain to nest further")
		assert.Equal(t, testExternalIssuer, sess.JWTClaims.Extra["external_issuer"],
			"external_issuer is always recorded, even when a genuine actor was also nested under act")
	})

	t.Run("self-issued delegation stays a single level with no external nesting", func(t *testing.T) {
		t.Parallel()
		h := newTestHandler(t, tj, 15*time.Minute)

		req, err := requestWith(t, h, tj.signToken(t, validClaims(), validExtraClaims()))
		require.NoError(t, err)

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		assert.Equal(t, "user-123", sess.JWTClaims.Subject,
			"self-issued subject must pass through unchanged, never qualified")
		act, ok := sess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		assert.Equal(t, testAgentClientID, act["sub"])
		assert.Equal(t, testIssuer, act["iss"], "outermost act.iss is always this server's own issuer")
		assert.Nil(t, act["act"], "self-issued delegation must not nest an external actor")
		assert.NotContains(t, sess.JWTClaims.Extra, "external_issuer",
			"self-issued delegation involves no external issuer to record")
	})

	// #5989 fix: an external issuer choosing a "sub" equal to a native
	// ToolHive user's UUID must never produce a delegated token whose "sub"
	// collides with that UUID — Cedar's extractClientIDFromClaims
	// (pkg/authz/authorizers/cedar/core.go) keys on "sub" alone, and native
	// ToolHive subjects are UUIDs from UserResolver.ResolveUser, never an
	// upstream provider's raw subject value.
	t.Run("external subject equal to a plausible native UUID is qualified, not collided", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		const nativeLikeUUID = "8a34c9e0-6b1a-4e5f-9c2d-1f0a7b3d5e6c"
		claims := externalClaims()
		claims.Subject = nativeLikeUUID
		claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
		token := externalJWKS.signToken(t, claims, map[string]any{"azp": "ext-agent"})

		req, err := requestWith(t, h, token)
		require.NoError(t, err)

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		assert.NotEqual(t, nativeLikeUUID, sess.JWTClaims.Subject,
			"the qualified subject must never equal the bare external sub, "+
				"or it could collide with a native user sharing that UUID")
		assert.Equal(t, testExternalIssuer+"#"+nativeLikeUUID, sess.JWTClaims.Subject)
	})

	// The documented precedence (see checkDelegationConsent and
	// resolveActorAuthorization's doc comments): a trusted external issuer
	// emitting a well-formed may_act naming this client bypasses external
	// actor authorization, but AllowedDelegateClients still applies. Only
	// covered at the checkDelegationConsent unit level until now — this
	// exercises it through the full handler.
	t.Run("external token carrying may_act records the issuer without nesting a phantom actor", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		claims := externalClaims()
		claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
		token := externalJWKS.signToken(t, claims, map[string]any{
			"may_act": map[string]any{"sub": testAgentClientID, "iss": testIssuer},
		})

		req, err := requestWith(t, h, token)
		require.NoError(t, err)

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		act, ok := sess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		assert.Equal(t, testAgentClientID, act["sub"])

		// External actor authorization is bypassed, and may_act.sub already
		// named the delegate directly via the outermost act.sub above, so
		// there is no client-namespace actor to nest. The external issuer is
		// still recorded (ValidatedClaims.ExternalIssuer is set unconditionally
		// by validateExternalToken) -- but as its own top-level claim, not as
		// a phantom, issuer-only hop under act.act: an act entry identifies a
		// party that acted, and an issuer alone identifies no party.
		assert.Nil(t, act["act"], "no actor was resolved, so act must not nest an issuer-only phantom hop")
		assert.Equal(t, testExternalIssuer, sess.JWTClaims.Extra["external_issuer"],
			"the external issuer must still be recorded, as its own top-level claim")
	})

	// maxDelegationDepth (10) bounds the prior chain depth + newLevels. The
	// external-actor wrapper adds a level of its own (newLevels=2) versus the
	// self-issued path (newLevels=1), so the external path's prior chain must
	// be one level shallower to fit:
	//   self-issued: depth 9 accepted (9+1=10); depth 10 rejected (10+1=11>10)
	//     — see "delegation chain under max depth is nested" /
	//     "delegation chain at max depth rejected" in
	//     TestTokenExchangeHandler_HandleTokenEndpointRequest.
	//   external:    depth 8 accepted (8+2=10); depth 9 rejected (9+2=11>10)
	// Split into two subtests (rather than one asserting both sides) so a
	// failure on the accept half can't hide a regression on the reject half.
	t.Run("external delegation at depth 8 fits exactly and preserves the full nested chain", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		req, err := requestWith(t, h, externalToken(t, nestedActChain(8)))
		require.NoError(t, err, "depth 8 plus the external wrapper must fit exactly at maxDelegationDepth")

		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		act, ok := sess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		external, ok := act["act"].(map[string]any)
		require.True(t, ok, "external actor/issuer must be nested under act.act")
		assert.Equal(t, "ext-agent", external["sub"])
		assert.Equal(t, testExternalIssuer, external["iss"])
		// The prior chain must be preserved under the external wrapper, not
		// dropped or overwritten by it — this is the provenance record
		// checkDelegationConsent's doc comment relies on being auditable.
		assert.Equal(t, nestedActChain(8), external["act"],
			"the prior act chain must be nested under the external wrapper, unchanged")
	})

	t.Run("external delegation at depth 9 is rejected as too deep", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		_, err := requestWith(t, h, externalToken(t, nestedActChain(9)))
		require.Error(t, err)
		assert.True(t, errors.Is(err, oauth2.ErrInvalidRequest))
		var rfcErr *oauth2.RFC6749Error
		require.True(t, errors.As(err, &rfcErr), "expected fosite RFC6749Error")
		assert.Contains(t, rfcErr.Reason(), "too deep")
	})

	// reExchange re-submits a first exchange's resulting session as a new
	// subject_token: the delegated token's own "iss" is always this server's
	// own issuer (see claimnames.QualifySubject's doc comment), so a second exchange
	// validates it via the self-issued path, not the external-issuer path.
	// It carries forward exactly the claims a real re-exchange would see on
	// the wire — client_id, the nested act chain, and external_issuer.
	reExchange := func(t *testing.T, h *Handler, sess *session.Session) (*oauth2.AccessRequest, error) {
		t.Helper()
		extra := map[string]any{"client_id": testAgentClientID}
		if act, ok := sess.JWTClaims.Extra["act"]; ok {
			extra["act"] = act
		}
		if externalIssuer, ok := sess.JWTClaims.Extra["external_issuer"]; ok {
			extra["external_issuer"] = externalIssuer
		}
		claims := validClaims()
		claims.Subject = sess.JWTClaims.Subject
		return requestWith(t, h, tj.signToken(t, claims, extra))
	}

	// #6473 regression: re-exchanging a delegated token that itself recorded
	// an external_issuer must not silently drop that provenance just because
	// the second exchange validates via the self-issued path.
	t.Run("external_issuer survives a self-issued re-exchange (may_act path)", func(t *testing.T) {
		t.Parallel()
		h := newTestHandlerWithValidator(multiValidator)

		claims := externalClaims()
		claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
		token := externalJWKS.signToken(t, claims, map[string]any{
			"may_act": map[string]any{"sub": testAgentClientID, "iss": testIssuer},
		})

		firstReq, err := requestWith(t, h, token)
		require.NoError(t, err)
		firstSess, ok := firstReq.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		require.Equal(t, testExternalIssuer, firstSess.JWTClaims.Extra["external_issuer"],
			"first exchange must record the external issuer")

		secondReq, err := reExchange(t, h, firstSess)
		require.NoError(t, err)
		secondSess, ok := secondReq.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		assert.Equal(t, testExternalIssuer, secondSess.JWTClaims.Extra["external_issuer"],
			"external_issuer must survive a self-issued re-exchange, not just the first hop")
	})

	t.Run("external_issuer survives a self-issued re-exchange (ActorMatcher-only path)", func(t *testing.T) {
		t.Parallel()
		actorMatcherValidator := newMultiValidator(t, tj, []TrustedIssuer{{
			IssuerURL:              testExternalIssuer,
			ExpectedAudience:       testExternalAudience,
			JWKSURL:                jwksServer.URL + "/jwks",
			ActorMatcher:           `claims.azp == "trusted-app"`,
			AllowedDelegateClients: []string{testAgentClientID},
		}})
		h := newTestHandlerWithValidator(actorMatcherValidator)

		claims := externalClaims()
		claims.Audience = jwt.Audience{testExternalAudience, testIssuer}
		token := externalJWKS.signToken(t, claims, map[string]any{"azp": "trusted-app"})

		firstReq, err := requestWith(t, h, token)
		require.NoError(t, err)
		firstSess, ok := firstReq.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		require.Equal(t, testExternalIssuer, firstSess.JWTClaims.Extra["external_issuer"],
			"first exchange must record the external issuer even with no actor resolved")
		firstAct, ok := firstSess.JWTClaims.Extra["act"].(map[string]any)
		require.True(t, ok, "act claim must be a map")
		assert.Nil(t, firstAct["act"], "ActorMatcher alone resolves no actor to nest")

		secondReq, err := reExchange(t, h, firstSess)
		require.NoError(t, err)
		secondSess, ok := secondReq.GetSession().(*session.Session)
		require.True(t, ok, "session should be *session.Session")
		assert.Equal(t, testExternalIssuer, secondSess.JWTClaims.Extra["external_issuer"],
			"external_issuer must survive a self-issued re-exchange even when no client-namespace actor was ever nested")
	})
}

// TestBuildActClaim_ExternalIssuerIsNeverNestedAsAPhantomActor locks in the
// design fix for a category error: an act object identifies a party that
// acted (RFC 8693 §4.1), so a bare {"iss": externalIssuer} entry -- naming
// no party -- must never be nested under act.act. When an actual actor was
// resolved (the allowlist path's ExternalActor), it nests correctly with
// both iss and sub. When no actor was resolved (the may_act-bearing or
// ActorMatcher-only path), act stays a single hop and the external issuer
// is reported only through buildActClaim's separate return value, which the
// caller records as its own external_issuer claim -- never inside act.
func TestBuildActClaim_ExternalIssuerIsNeverNestedAsAPhantomActor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		claims          *ValidatedClaims
		wantNestedActor bool
	}{
		{
			name: "allowlist path nests the allowlisted external actor",
			claims: &ValidatedClaims{
				Subject:        "ext-user-456",
				ExternalIssuer: testExternalIssuer,
				ExternalActor:  "ext-agent",
			},
			wantNestedActor: true,
		},
		{
			name: "may_act path with no ExternalActor nests nothing under act",
			claims: &ValidatedClaims{
				Subject:        "ext-user-456",
				ExternalIssuer: testExternalIssuer,
				ExternalActor:  "",
			},
			wantNestedActor: false,
		},
		{
			// newLevels stays 1 (not 2) on the no-actor path, so a prior
			// chain of depth maxDelegationDepth-1 must fit exactly here,
			// unlike the external-actor case in
			// "external delegation at depth 8 fits exactly...", which only
			// admits depth-8 because its newLevels is 2. Pins the depth
			// arithmetic for the no-actor-plus-prior-chain combination,
			// which no other test exercises.
			name: "may_act path with a prior chain: no actor wrapper means one more level of prior chain fits",
			claims: &ValidatedClaims{
				Subject:        "ext-user-456",
				ExternalIssuer: testExternalIssuer,
				ExternalActor:  "",
				Extra:          map[string]any{"act": nestedActChain(maxDelegationDepth - 1)},
			},
			wantNestedActor: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			act, err := buildActClaim(tt.claims, testIssuer, testAgentClientID)
			require.NoError(t, err)

			// The external issuer is always reported via externalOrigin,
			// regardless of whether an actor was also resolved.
			assert.Equal(t, testExternalIssuer, externalOrigin(tt.claims))

			if !tt.wantNestedActor {
				if prior, ok := tt.claims.Extra["act"]; ok {
					assert.Equal(t, prior, act["act"],
						"with no actor to nest, the prior chain must hang directly under the outer hop, unchanged")
				} else {
					assert.Nil(t, act["act"], "no actor was resolved, so act must not nest a phantom, issuer-only hop")
				}
				return
			}
			nested, ok := act["act"].(map[string]any)
			require.True(t, ok, "a genuine actor must nest under act.act")
			assert.Equal(t, testExternalIssuer, nested["iss"])
			assert.Equal(t, "ext-agent", nested["sub"])
		})
	}
}

// TestExternalOrigin_CarriesForwardOnReExchange covers the fix
// for the provenance-loss bug: a self-issued subject token being re-exchanged
// validates via SelfIssuedTokenValidator, which never sets
// ValidatedClaims.ExternalIssuer, so without reading back the subject
// token's own "external_issuer" claim, a second exchange would silently drop
// the fact that an earlier hop involved an external issuer.
func TestExternalOrigin_CarriesForwardOnReExchange(t *testing.T) {
	t.Parallel()

	const freshIssuer = "https://fresh-external-issuer.example.com"
	const priorIssuer = "https://prior-external-issuer.example.com"

	tests := []struct {
		name   string
		claims *ValidatedClaims
		want   string
	}{
		{
			name: "a fresh external issuer this hop wins over a stale prior one",
			claims: &ValidatedClaims{
				ExternalIssuer: freshIssuer,
				Extra:          map[string]any{"external_issuer": priorIssuer},
			},
			want: freshIssuer,
		},
		{
			name: "no fresh external issuer this hop carries the prior one forward",
			claims: &ValidatedClaims{
				Extra: map[string]any{"external_issuer": priorIssuer},
			},
			want: priorIssuer,
		},
		{
			name:   "neither this hop nor the subject token has an external issuer",
			claims: &ValidatedClaims{},
			want:   "",
		},
		{
			name: "a non-string prior external_issuer is ignored, not carried forward",
			claims: &ValidatedClaims{
				Extra: map[string]any{"external_issuer": 12345},
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, externalOrigin(tt.claims))
		})
	}
}

func TestChainToAct_EmptyIdentityHop(t *testing.T) {
	t.Parallel()

	act, err := chainToAct([]coreaudit.DelegatedActor{{}})

	require.Error(t, err)
	assert.Nil(t, act)
}

// mockConfig implements the tokenExchangeConfig interface for testing.
type mockConfig struct {
	scopeStrategy    oauth2.ScopeStrategy
	audienceStrategy oauth2.AudienceStrategy
	accessLifespan   time.Duration
}

func (m *mockConfig) GetScopeStrategy(_ context.Context) oauth2.ScopeStrategy {
	return m.scopeStrategy
}

func (m *mockConfig) GetAudienceStrategy(_ context.Context) oauth2.AudienceStrategy {
	return m.audienceStrategy
}

func (m *mockConfig) GetAccessTokenLifespan(_ context.Context) time.Duration {
	if m.accessLifespan > 0 {
		return m.accessLifespan
	}
	return 15 * time.Minute
}

// mockAccessTokenStrategy is a minimal hoauth2.AccessTokenStrategy that issues
// deterministic opaque tokens without any JWT signing machinery.
type mockAccessTokenStrategy struct {
	generateErr error
}

func (*mockAccessTokenStrategy) AccessTokenSignature(_ context.Context, token string) string {
	return "sig-" + token
}

func (m *mockAccessTokenStrategy) GenerateAccessToken(_ context.Context, _ oauth2.Requester) (string, string, error) {
	if m.generateErr != nil {
		return "", "", m.generateErr
	}
	return "test-access-token", "test-signature", nil
}

func (*mockAccessTokenStrategy) IsOpaqueAccessToken(_ context.Context, _ string) bool {
	return false
}

func (*mockAccessTokenStrategy) ValidateAccessToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return nil
}

// mockAccessTokenStorage is a minimal hoauth2.AccessTokenStorage that records
// the persisted session signature and never fails.
type mockAccessTokenStorage struct {
	createdSig  string
	createErr   error
	createdReqs []oauth2.Requester
}

func (m *mockAccessTokenStorage) CreateAccessTokenSession(_ context.Context, signature string, req oauth2.Requester) error {
	if m.createErr != nil {
		return m.createErr
	}
	m.createdSig = signature
	m.createdReqs = append(m.createdReqs, req)
	return nil
}

func (*mockAccessTokenStorage) GetAccessTokenSession(_ context.Context, _ string, _ oauth2.Session) (oauth2.Requester, error) {
	return nil, oauth2.ErrNotFound
}

func (*mockAccessTokenStorage) DeleteAccessTokenSession(_ context.Context, _ string) error {
	return nil
}

// mockHandleHelperConfig implements hoauth2.HandleHelperConfigProvider, providing
// both access and refresh token lifespans required by HandleHelper.
type mockHandleHelperConfig struct {
	accessLifespan  time.Duration
	refreshLifespan time.Duration
}

func (m *mockHandleHelperConfig) GetAccessTokenLifespan(_ context.Context) time.Duration {
	if m.accessLifespan > 0 {
		return m.accessLifespan
	}
	return 15 * time.Minute
}

func (m *mockHandleHelperConfig) GetRefreshTokenLifespan(_ context.Context) time.Duration {
	if m.refreshLifespan > 0 {
		return m.refreshLifespan
	}
	return 30 * 24 * time.Hour
}

// newTestHandlerWithHelper builds a Handler wired with a real hoauth2.HandleHelper
// backed by mock strategy/storage, enabling PopulateTokenEndpointResponse tests.
// The delegation lifespan is fixed at 15 minutes; only accessLifespan varies
// across callers.
func newTestHandlerWithHelper(t *testing.T, tj *testJWKS, accessLifespan time.Duration,
	strategy *mockAccessTokenStrategy, storage *mockAccessTokenStorage) *Handler {
	t.Helper()

	const delegationLifespan = 15 * time.Minute

	validator, err := NewSelfIssuedTokenValidator(tj.publicJWKS(), testIssuer, []string{testIssuer})
	require.NoError(t, err)

	cfg := &mockConfig{
		scopeStrategy:    oauth2.ExactScopeStrategy,
		audienceStrategy: oauth2.PrefixResourceStrategy,
		accessLifespan:   accessLifespan,
	}

	return &Handler{
		HandleHelper: &hoauth2.HandleHelper{
			AccessTokenStrategy: strategy,
			AccessTokenStorage:  storage,
			Config: &mockHandleHelperConfig{
				accessLifespan: accessLifespan,
			},
		},
		validator:          validator,
		issuer:             testIssuer,
		delegationLifespan: delegationLifespan,
		allowedAudiences:   []string{testIssuer},
		config:             cfg,
	}
}

func TestTokenExchangeHandler_PopulateTokenEndpointResponse(t *testing.T) {
	t.Parallel()

	tj := newTestJWKS(t)

	t.Run("wrong grant type returns ErrUnknownRequest", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{}
		h := newTestHandlerWithHelper(t, tj, 15*time.Minute, strategy, storage)

		req := newAccessRequest(t, defaultClient(), defaultFormValues(t, tj))
		// Override grant type so CanHandleTokenEndpointRequest returns false.
		req.GrantTypes = oauth2.Arguments{"client_credentials"}

		responder := oauth2.NewAccessResponse()
		err := h.PopulateTokenEndpointResponse(context.Background(), req, responder)

		require.Error(t, err)
		assert.True(t, errors.Is(err, oauth2.ErrUnknownRequest),
			"expected ErrUnknownRequest, got: %v", err)
		// No token should have been issued on this error path.
		assert.Empty(t, responder.GetAccessToken())
		assert.Empty(t, storage.createdSig)
	})

	t.Run("client without token-exchange grant returns ErrUnauthorizedClient", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{}
		h := newTestHandlerWithHelper(t, tj, 15*time.Minute, strategy, storage)
		h.authorizationDetailsRegistry = newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
			return authorizationdetails.Result{Entries: req.Entries}, nil
		})

		// Client is allowed client_credentials only, not token-exchange.
		client := defaultClient()
		client.GrantTypes = oauth2.Arguments{"client_credentials"}
		req := newAccessRequest(t, client, defaultFormValues(t, tj))
		req.GetRequestForm().Set("authorization_details", `[{"type":"read"}]`)
		req.SetSession(&session.Session{})

		responder := oauth2.NewAccessResponse()
		err := h.PopulateTokenEndpointResponse(context.Background(), req, responder)

		require.Error(t, err)
		assert.True(t, errors.Is(err, oauth2.ErrUnauthorizedClient),
			"expected ErrUnauthorizedClient, got: %v", err)
		// No token should have been issued.
		assert.Empty(t, responder.GetAccessToken())
		assert.Nil(t, responder.GetExtra("authorization_details"))
		assert.Empty(t, storage.createdSig)
	})

	t.Run("successful populate sets issued_token_type and access token", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{}
		// Access token lifespan larger than the delegation lifespan so the
		// session expiry (capped at delegation lifespan) is the binding lifetime.
		h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)

		req := newAccessRequest(t, defaultClient(), defaultFormValues(t, tj))
		require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

		responder := oauth2.NewAccessResponse()
		require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), req, responder))

		// RFC 8693 Section 2.2.1: response MUST include issued_token_type.
		assert.Equal(t, oauthproto.TokenTypeAccessToken, responder.GetExtra("issued_token_type"))
		// The mock strategy issues a fixed opaque token; verify it propagated.
		assert.Equal(t, "test-access-token", responder.GetAccessToken())
		assert.Equal(t, "bearer", responder.GetTokenType())
		assert.Nil(t, responder.GetExtra("authorization_details"))
		// The session should have been persisted via CreateAccessTokenSession.
		assert.Equal(t, "test-signature", storage.createdSig)
		require.Len(t, storage.createdReqs, 1)
	})

	t.Run("authorization_details echoed as JSON only after successful issuance", func(t *testing.T) {
		t.Parallel()

		const bigEntry = `{"type":"custom","nested":{"big":1234567890123456789012345678901234567890,"nullable":null},"array":[3,1,2]}`
		tests := []struct {
			name        string
			details     string
			hookResult  []json.RawMessage
			wantEcho    bool
			wantEntries string
			wantCalls   int
		}{
			{name: "empty parameter is omitted"},
			{name: "empty array is echoed", details: "[]", wantEcho: true, wantEntries: "[]"},
			{
				name:        "large numbers keep their precision",
				details:     "[" + bigEntry + "]",
				wantEcho:    true,
				wantEntries: "[" + bigEntry + "]",
				wantCalls:   1,
			},
			{
				name:        "echo is the hook result, not the request",
				details:     `[{"type":"custom","scope":"wide"}]`,
				hookResult:  []json.RawMessage{json.RawMessage(`{"type":"custom","scope":"narrow"}`)},
				wantEcho:    true,
				wantEntries: `[{"type":"custom","scope":"narrow"}]`,
				wantCalls:   1,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				strategy := &mockAccessTokenStrategy{}
				storage := &mockAccessTokenStorage{}
				h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)
				callbackCount := 0
				registry, err := authorizationdetails.New(map[string]authorizationdetails.Type{
					"custom": {
						GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
						Grant: func(_ context.Context, req authorizationdetails.Request) (authorizationdetails.Result, error) {
							callbackCount++
							if tt.hookResult != nil {
								return authorizationdetails.Result{Entries: tt.hookResult}, nil
							}
							return authorizationdetails.Result{Entries: req.Entries}, nil
						},
					},
				})
				require.NoError(t, err)
				h.authorizationDetailsRegistry = registry

				form := defaultFormValues(t, tj)
				form.Set("authorization_details", tt.details)
				req := newAccessRequest(t, defaultClient(), form)
				require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))
				assert.Equal(t, tt.wantCalls, callbackCount)

				responder := oauth2.NewAccessResponse()
				require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), req, responder))
				assert.Equal(t, tt.wantCalls, callbackCount, "response population must not rerun hooks")
				require.Len(t, storage.createdReqs, 1)
				assert.NotContains(t, storage.createdReqs[0].GetRequestForm(), "authorization_details",
					"authorization_details must not be persisted with the issued token")

				if !tt.wantEcho {
					assert.Nil(t, responder.GetExtra("authorization_details"))
					return
				}

				responseJSON, err := json.Marshal(responder.ToMap())
				require.NoError(t, err)
				var response map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(responseJSON, &response))
				echoed, ok := response["authorization_details"]
				require.True(t, ok, "authorization_details must appear in the serialized response")
				assert.Equal(t, json.RawMessage(tt.wantEntries), echoed)

				var entries []json.RawMessage
				require.NoError(t, json.Unmarshal(echoed, &entries), "authorization_details must serialize as an array, not a JSON string")
			})
		}
	})

	t.Run("lifetime capped by subject token expiry", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{}
		// Subject token expires in 5 minutes; delegation max is 15; access
		// token lifespan default is 1h. The effective issued lifetime must be
		// capped at the subject token's remaining life (~5 minutes).
		h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)

		claims := validClaims()
		claims.Expiry = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
		token := tj.signToken(t, claims, validExtraClaims())
		form := url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {token},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
		}

		req := newAccessRequest(t, defaultClient(), form)
		require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

		responder := oauth2.NewAccessResponse()
		require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), req, responder))

		// getExpiresIn in HandleHelper computes expires_in from the session's
		// ExpiresAt minus now. The capping logic in PopulateTokenEndpointResponse
		// sets that ExpiresAt from the delegation lifetime computation (min of
		// subject remaining and delegationLifespan). Subject expires in ~5 min,
		// delegationLifespan is 15 min, so ExpiresIn should be ~5 min (< 6 min).
		expiresIn := responder.ToMap()["expires_in"]
		require.NotNil(t, expiresIn)
		// fosite serializes expires_in as an int (seconds). Tolerate the type.
		var secs int64
		switch v := expiresIn.(type) {
		case int:
			secs = int64(v)
		case int64:
			secs = v
		case float64:
			secs = int64(v)
		default:
			t.Fatalf("unexpected expires_in type %T: %v", expiresIn, expiresIn)
		}
		assert.Greater(t, secs, int64((4 * time.Minute).Seconds()),
			"expires_in should be capped near subject token remaining (~5m), got %d", secs)
		assert.Less(t, secs, int64((6 * time.Minute).Seconds()),
			"expires_in should be capped near subject token remaining (~5m), got %d", secs)
	})

	t.Run("AccessTokenStrategy error propagates", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{
			generateErr: errors.New("strategy failure"),
		}
		storage := &mockAccessTokenStorage{}
		h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)
		h.authorizationDetailsRegistry = newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
			return authorizationdetails.Result{Entries: req.Entries}, nil
		})

		req := newAccessRequest(t, defaultClient(), defaultFormValues(t, tj))
		req.GetRequestForm().Set("authorization_details", `[{"type":"read"}]`)
		require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

		responder := oauth2.NewAccessResponse()
		err := h.PopulateTokenEndpointResponse(context.Background(), req, responder)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "strategy failure")
		assert.Nil(t, responder.GetExtra("authorization_details"))
		// No session should have been persisted on failure.
		assert.Empty(t, storage.createdSig)
	})

	t.Run("stale session expiry fails closed instead of falling back to full lifespan", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{}
		h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)
		h.authorizationDetailsRegistry = newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
			return authorizationdetails.Result{Entries: req.Entries}, nil
		})

		form := defaultFormValues(t, tj)
		form.Set("authorization_details", `[{"type":"read"}]`)
		req := newAccessRequest(t, defaultClient(), form)
		require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

		// Simulate the narrow window where the session's bound expiry (set by
		// HandleTokenEndpointRequest) elapses before PopulateTokenEndpointResponse runs.
		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok)
		sess.SetExpiresAt(oauth2.AccessToken, time.Now().Add(-time.Second))

		responder := oauth2.NewAccessResponse()
		err := h.PopulateTokenEndpointResponse(context.Background(), req, responder)

		require.Error(t, err)
		assert.True(t, errors.Is(err, oauth2.ErrInvalidGrant),
			"expected ErrInvalidGrant, got: %v", err)
		var rfcErr *oauth2.RFC6749Error
		require.ErrorAs(t, err, &rfcErr)
		assert.Equal(t, "The delegated token's bound lifetime has already elapsed.", rfcErr.HintField)
		assert.Empty(t, responder.GetAccessToken())
		assert.Nil(t, responder.GetExtra("authorization_details"))
		assert.Empty(t, storage.createdSig)
	})

	t.Run("AccessTokenStorage error propagates", func(t *testing.T) {
		t.Parallel()

		strategy := &mockAccessTokenStrategy{}
		storage := &mockAccessTokenStorage{
			createErr: errors.New("storage failure"),
		}
		h := newTestHandlerWithHelper(t, tj, time.Hour, strategy, storage)
		h.authorizationDetailsRegistry = newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
			return authorizationdetails.Result{Entries: req.Entries}, nil
		})

		req := newAccessRequest(t, defaultClient(), defaultFormValues(t, tj))
		req.GetRequestForm().Set("authorization_details", `[{"type":"read"}]`)
		require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

		responder := oauth2.NewAccessResponse()
		err := h.PopulateTokenEndpointResponse(context.Background(), req, responder)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "storage failure")
		// Neither response member is set when token persistence fails.
		assert.Nil(t, responder.GetExtra("issued_token_type"))
		assert.Nil(t, responder.GetExtra("authorization_details"))
	})
}

// TestGrantAndBoundAudiences_SPIFFEClient checks that the handler hands SPIFFE
// clients to server.GrantSingleResource (one refusal row, the full rule is
// covered by server.TestGrantSingleResource) and then bounds the result by the
// subject token's audience.
func TestGrantAndBoundAudiences_SPIFFEClient(t *testing.T) {
	t.Parallel()

	const (
		permitted    = testIssuer
		notPermitted = "https://other.example.com"
	)
	tests := []struct {
		name        string
		form        url.Values
		subjectAud  []string
		wantGranted []string
		wantErr     error
	}{
		{
			name: "one resource in the association is granted", form: url.Values{"resource": {permitted}},
			subjectAud: []string{permitted}, wantGranted: []string{permitted},
		},
		{
			name: "audience parameter is rejected", form: url.Values{"audience": {permitted}},
			subjectAud: []string{permitted}, wantErr: server.ErrInvalidTarget,
		},
		{
			name: "resource outside the subject token audience is rejected", form: url.Values{"resource": {permitted}},
			subjectAud: []string{notPermitted}, wantErr: server.ErrInvalidTarget,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tj := newTestJWKS(t)
			h := newTestHandler(t, tj, time.Hour)
			h.allowedAudiences = []string{permitted, notPermitted}
			client := spiffetest.AuthenticatedClient(t, spiffetest.WithResources(permitted))
			req := newAccessRequest(t, client, tt.form)

			err := h.grantAndBoundAudiences(
				context.Background(), req, client, &ValidatedClaims{Audience: tt.subjectAud})
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.True(t, errors.Is(err, tt.wantErr), "got %v", err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantGranted, []string(req.GetGrantedAudience()))
		})
	}
}

// TestHandleTokenEndpointRequest_SPIFFESubjectTokenOwnership proves the SPIFFE
// ID of the caller reaches the consent check: two workloads share one client ID
// through a wildcard association, and only the one a client_credentials token
// was issued to may exchange it.
func TestHandleTokenEndpointRequest_SPIFFESubjectTokenOwnership(t *testing.T) {
	t.Parallel()

	const (
		workloadA = "spiffe://example.org/ns/default/agent-a"
		workloadB = "spiffe://example.org/ns/default/agent-b"
	)
	tests := []struct {
		name    string
		caller  string
		act     map[string]any
		sub     string
		wantErr bool
	}{
		{name: "the workload the token was issued to", caller: workloadA, sub: workloadA},
		{name: "a sibling workload with the same client ID", caller: workloadB, sub: workloadA, wantErr: true},
		{
			name:   "a sibling re-exchanging a token naming the workload in sub and the client in act",
			caller: workloadB, sub: workloadA, act: map[string]any{"sub": testAgentClientID}, wantErr: true,
		},
		{
			name:   "the workload exchanging a user token whose act.sub is the client ID",
			caller: workloadA, sub: "user-123", act: map[string]any{"sub": testAgentClientID}, wantErr: true,
		},
		{
			name:   "a sibling exchanging a user token whose act.sub is the client ID",
			caller: workloadB, sub: "user-123", act: map[string]any{"sub": testAgentClientID}, wantErr: true,
		},
		{
			name:   "the workload exchanging a user token whose act.sub is its SPIFFE ID",
			caller: workloadA, sub: "user-123", act: map[string]any{"sub": workloadA},
		},
		{
			name:   "a sibling exchanging a user token whose act.sub names the workload",
			caller: workloadB, sub: "user-123", act: map[string]any{"sub": workloadA}, wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tj := newTestJWKS(t)
			h := newTestHandler(t, tj, time.Hour)
			claims := validClaims()
			claims.Subject = tt.sub
			extra := validExtraClaims()
			if tt.act != nil {
				extra["act"] = tt.act
			}
			form := url.Values{
				"grant_type":         {oauthproto.GrantTypeTokenExchange},
				"subject_token":      {tj.signToken(t, claims, extra)},
				"subject_token_type": {oauthproto.TokenTypeAccessToken},
				"resource":           {testIssuer},
			}
			client := spiffetest.AuthenticatedClient(t,
				spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(tt.caller),
				spiffetest.WithResources(testIssuer))
			req := newAccessRequest(t, client, form)

			err := h.HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantErr {
				require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "different workload")
				return
			}
			require.NoError(t, err)
		})
	}
}

// signingAccessTokenStrategy is an AccessTokenStrategy that issues a real JWT
// built from the requester's session, signed with the test key, so an issued
// token can be presented as the next exchange's subject token.
type signingAccessTokenStrategy struct {
	t  *testing.T
	tj *testJWKS
}

func (*signingAccessTokenStrategy) AccessTokenSignature(_ context.Context, token string) string {
	return "sig-" + token
}

func (s *signingAccessTokenStrategy) GenerateAccessToken(_ context.Context, req oauth2.Requester) (string, string, error) {
	sess, ok := req.GetSession().(*session.Session)
	require.True(s.t, ok, "session must be a *session.Session")
	claims := validClaims()
	claims.Subject = sess.JWTClaims.Subject
	token := s.tj.signToken(s.t, claims, sess.JWTClaims.Extra)
	return token, "sig-" + token, nil
}

func (*signingAccessTokenStrategy) IsOpaqueAccessToken(_ context.Context, _ string) bool {
	return false
}

func (*signingAccessTokenStrategy) ValidateAccessToken(_ context.Context, _ oauth2.Requester, _ string) error {
	return nil
}

// TestHandleTokenEndpointRequest_SPIFFEBindingSurvivesReExchange does a real
// round trip: a workload exchanges a token without an actor token, the issued
// access token is fed back as the next subject token, and a sibling workload
// sharing the client ID is refused while the workload itself is accepted.
func TestHandleTokenEndpointRequest_SPIFFEBindingSurvivesReExchange(t *testing.T) {
	t.Parallel()

	const (
		workloadA = "spiffe://example.org/ns/default/agent-a"
		workloadB = "spiffe://example.org/ns/default/agent-b"
	)
	tj := newTestJWKS(t)
	h := newTestHandlerWithHelper(t, tj, time.Hour, &mockAccessTokenStrategy{}, &mockAccessTokenStorage{})
	h.AccessTokenStrategy = &signingAccessTokenStrategy{t: t, tj: tj}

	exchange := func(caller, subjectToken string) (string, *session.Session, error) {
		form := url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {subjectToken},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
			"resource":           {testIssuer},
		}
		client := spiffetest.AuthenticatedClient(t,
			spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(caller),
			spiffetest.WithResources(testIssuer))
		req := newAccessRequest(t, client, form)
		if err := h.HandleTokenEndpointRequest(context.Background(), req); err != nil {
			return "", nil, err
		}
		responder := oauth2.NewAccessResponse()
		if err := h.PopulateTokenEndpointResponse(context.Background(), req, responder); err != nil {
			return "", nil, err
		}
		sess, ok := req.GetSession().(*session.Session)
		require.True(t, ok, "session must be a *session.Session")
		return responder.GetAccessToken(), sess, nil
	}
	requireDifferentWorkload := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
		assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, "different workload")
	}

	// The user's token delegated to workload A through an actor token.
	delegated := tj.signToken(t, validClaims(), func() map[string]any {
		extra := validExtraClaims()
		extra["act"] = map[string]any{"sub": workloadA}
		return extra
	}())

	_, _, err := exchange(workloadB, delegated)
	requireDifferentWorkload(t, err)

	// A exchanges it without an actor token: act.sub is A's SPIFFE ID, and the
	// client_id claim stays the shared client ID.
	issued, sess, err := exchange(workloadA, delegated)
	require.NoError(t, err)
	require.NotEmpty(t, issued)
	act, ok := sess.JWTClaims.Extra["act"].(map[string]any)
	require.True(t, ok, "act claim must be a map")
	assert.Equal(t, workloadA, act["sub"])
	assert.Equal(t, testAgentClientID, sess.JWTClaims.Extra["client_id"])

	_, _, err = exchange(workloadB, issued)
	requireDifferentWorkload(t, err)

	again, sess, err := exchange(workloadA, issued)
	require.NoError(t, err)
	act, ok = sess.JWTClaims.Extra["act"].(map[string]any)
	require.True(t, ok, "act claim must be a map")
	assert.Equal(t, workloadA, act["sub"])

	// The chain keeps working for A and stays closed to B at every hop.
	_, _, err = exchange(workloadB, again)
	requireDifferentWorkload(t, err)
}

// TestHandleTokenEndpointRequest_SPIFFEActorToken proves an authenticated SPIFFE
// caller can only present an actor_token whose subject is its own SPIFFE ID, so
// a sibling workload cannot borrow another workload's identity as act.sub or to
// satisfy a may_act claim.
func TestHandleTokenEndpointRequest_SPIFFEActorToken(t *testing.T) {
	t.Parallel()

	const (
		workloadA = "spiffe://example.org/ns/default/agent-a"
		workloadB = "spiffe://example.org/ns/default/agent-b"
	)
	tests := []struct {
		name         string
		caller       string
		actorSubject string
		mayAct       string
		wantErr      error
		wantHint     string
		wantActSub   string
	}{
		{
			name: "caller presents its own client_credentials token", caller: workloadA,
			actorSubject: workloadA, wantActSub: workloadA,
		},
		{
			name: "caller presents a sibling's client_credentials token", caller: workloadB,
			actorSubject: workloadA, wantErr: oauth2.ErrInvalidRequest,
			wantHint: "does not match the authenticated workload",
		},
		{
			name: "sibling cannot satisfy a may_act naming the other workload", caller: workloadB,
			actorSubject: workloadA, mayAct: workloadA, wantErr: oauth2.ErrInvalidRequest,
			wantHint: "does not match the authenticated workload",
		},
		{
			name: "caller's own actor token satisfies a may_act naming it", caller: workloadA,
			actorSubject: workloadA, mayAct: workloadA, wantActSub: workloadA,
		},
		{
			name: "caller cannot assert a distinct actor", caller: workloadA,
			actorSubject: "other-agent", wantErr: oauth2.ErrInvalidRequest,
			wantHint: "does not match the authenticated workload",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tj := newTestJWKS(t)
			h := newTestHandler(t, tj, time.Hour)
			extra := validExtraClaims()
			subjectClaims := validClaims()
			if tt.mayAct != "" {
				extra["may_act"] = map[string]any{"sub": tt.mayAct}
			} else {
				// Without may_act the subject token must belong to the caller.
				subjectClaims.Subject = tt.caller
			}
			form := url.Values{
				"grant_type":         {oauthproto.GrantTypeTokenExchange},
				"subject_token":      {tj.signToken(t, subjectClaims, extra)},
				"subject_token_type": {oauthproto.TokenTypeAccessToken},
				"actor_token":        {signActorToken(t, tj, tt.actorSubject)},
				"actor_token_type":   {oauthproto.TokenTypeJWT},
				"resource":           {testIssuer},
			}
			client := spiffetest.AuthenticatedClient(t,
				spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(tt.caller),
				spiffetest.WithResources(testIssuer))
			req := newAccessRequest(t, client, form)

			err := h.HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, tt.wantHint)
				return
			}
			require.NoError(t, err)
			sess, ok := req.GetSession().(*session.Session)
			require.True(t, ok)
			act, ok := sess.JWTClaims.Extra["act"].(map[string]interface{})
			require.True(t, ok, "act claim must be a map")
			assert.Equal(t, tt.wantActSub, act["sub"])
		})
	}
}

// TestHandleTokenEndpointRequest_NonSPIFFEActorIdentity proves a client that is
// not a SPIFFE client always acts as its own client ID: an actor_token may only
// name that client ID, and a client whose ID is in the SPIFFE ID namespace is
// refused whether or not it sends an actor_token. Without the subject check, a
// delegate client that obtained a token with sub = A by exchange could present
// it as an actor_token and act as A.
func TestHandleTokenEndpointRequest_NonSPIFFEActorIdentity(t *testing.T) {
	t.Parallel()

	const workloadA = "spiffe://example.org/ns/default/agent-a"
	tests := []struct {
		name         string
		clientID     string
		actorSubject string
		wantErr      error
		wantHint     string
	}{
		{name: "no actor token", clientID: testAgentClientID},
		{name: "actor token subject is the client ID", clientID: testAgentClientID, actorSubject: testAgentClientID},
		{
			name: "actor token subject is another identity", clientID: testAgentClientID,
			actorSubject: "workload-a", wantErr: oauth2.ErrInvalidRequest,
			wantHint: "does not match the authenticated client",
		},
		{
			name: "actor token subject is a SPIFFE ID", clientID: testAgentClientID,
			actorSubject: workloadA, wantErr: oauth2.ErrInvalidRequest,
			wantHint: "does not match the authenticated client",
		},
		{
			name: "SPIFFE-prefixed client ID without actor token", clientID: workloadA,
			wantErr: oauth2.ErrUnauthorizedClient, wantHint: "reserved for SPIFFE IDs",
		},
		{
			name: "upper-case SPIFFE-prefixed client ID without actor token", clientID: "SPIFFE:x",
			wantErr: oauth2.ErrUnauthorizedClient, wantHint: "reserved for SPIFFE IDs",
		},
		{
			name: "SPIFFE-prefixed client ID with an actor token naming itself", clientID: workloadA,
			actorSubject: workloadA, wantErr: oauth2.ErrUnauthorizedClient, wantHint: "reserved for SPIFFE IDs",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tj := newTestJWKS(t)
			h := newTestHandler(t, tj, time.Hour)
			// may_act names the identity the actor token asserts (or the client
			// itself), so consent never decides the outcome.
			mayAct := tt.clientID
			if tt.actorSubject != "" {
				mayAct = tt.actorSubject
			}
			extra := validExtraClaims()
			extra["may_act"] = map[string]any{"sub": mayAct}
			form := defaultFormValues(t, tj)
			form.Set("subject_token", tj.signToken(t, validClaims(), extra))
			if tt.actorSubject != "" {
				form.Set("actor_token", signActorTokenForClient(t, tj, tt.actorSubject, tt.clientID))
				form.Set("actor_token_type", oauthproto.TokenTypeJWT)
			}
			client := defaultClient()
			client.ID = tt.clientID
			req := newAccessRequest(t, client, form)

			err := h.HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, tt.wantHint)
				return
			}
			require.NoError(t, err)
			sess, ok := req.GetSession().(*session.Session)
			require.True(t, ok, "session must be a *session.Session")
			assert.Equal(t, map[string]any{"iss": testIssuer, "sub": tt.clientID}, sess.JWTClaims.Extra["act"])
			assert.Equal(t, tt.clientID, sess.JWTClaims.Extra["client_id"])
		})
	}
}

// TestGrantAndBoundAudiences_DelegateClientKeepsGenericPath proves a
// non-SPIFFE client may still send audience= and still gets the default
// audience when it sends no target.
func TestGrantAndBoundAudiences_DelegateClientKeepsGenericPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		requested oauth2.Arguments
	}{
		{name: "audience parameter is granted", requested: oauth2.Arguments{testIssuer}},
		{name: "no target gets the default audience"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tj := newTestJWKS(t)
			h := newTestHandler(t, tj, time.Hour)
			h.allowedAudiences = []string{testIssuer}
			client := &oauth2.DefaultClient{ID: "delegate", Audience: []string{testIssuer}}
			req := newAccessRequest(t, client, url.Values{})
			req.SetRequestedAudience(tt.requested)

			require.NoError(t, h.grantAndBoundAudiences(
				context.Background(), req, client, &ValidatedClaims{Audience: []string{testIssuer}}))
			assert.Equal(t, []string{testIssuer}, []string(req.GetGrantedAudience()))
		})
	}
}

// resourceListClient is a plain client that is not a SPIFFE client but carries a
// resource list.
type resourceListClient struct {
	*oauth2.DefaultClient
	resources []string
}

func (c resourceListClient) Resources() []string { return c.resources }

// TestGrantAndBoundAudiences_ResourceListClientGetsSingleResourceRule proves the
// single-resource rule is chosen by the Resources capability, not by the SPIFFE
// wrapper type: a sub-path of a listed resource, which the generic path would
// grant, is refused.
func TestGrantAndBoundAudiences_ResourceListClientGetsSingleResourceRule(t *testing.T) {
	t.Parallel()

	const subPath = testIssuer + "/v1"
	tj := newTestJWKS(t)
	h := newTestHandler(t, tj, time.Hour)
	h.allowedAudiences = []string{testIssuer, subPath}
	client := resourceListClient{
		DefaultClient: &oauth2.DefaultClient{ID: "scoped"},
		resources:     []string{testIssuer},
	}
	req := newAccessRequest(t, client, url.Values{"resource": {subPath}})

	err := h.grantAndBoundAudiences(
		context.Background(), req, client, &ValidatedClaims{Audience: []string{subPath}})
	require.Error(t, err)
	assert.True(t, errors.Is(err, server.ErrInvalidTarget), "got %v", err)
}

// TestGrantAndBoundAudiences_DelegateClientGrantsSubPathResource proves the
// generic path grants a sub-path of a registered audience as a resource, which
// the SPIFFE path rejects (see server.TestGrantSingleResource in
// pkg/authserver/server/audience_test.go).
func TestGrantAndBoundAudiences_DelegateClientGrantsSubPathResource(t *testing.T) {
	t.Parallel()

	const subPath = testIssuer + "/v1"
	tj := newTestJWKS(t)
	h := newTestHandler(t, tj, time.Hour)
	h.allowedAudiences = []string{testIssuer, subPath}
	client := &oauth2.DefaultClient{ID: "delegate", Audience: []string{testIssuer}}
	req := newAccessRequest(t, client, url.Values{"resource": {subPath}})

	require.NoError(t, h.grantAndBoundAudiences(
		context.Background(), req, client, &ValidatedClaims{Audience: []string{subPath}}))
	assert.Equal(t, []string{subPath}, []string(req.GetGrantedAudience()))
}

func TestIssueBoundedAccessTokenBuildsElapsedErrorOnlyWhenElapsed(t *testing.T) {
	t.Parallel()

	errElapsed := errors.New("bound lifetime elapsed")

	tests := []struct {
		name           string
		sessionExpiry  time.Time
		wantCalls      int
		wantErrElapsed bool
	}{
		{name: "no session expiry does not call elapsed", wantCalls: 0},
		{name: "future session expiry does not call elapsed", sessionExpiry: time.Now().Add(time.Hour), wantCalls: 0},
		{
			name:           "past session expiry calls elapsed and returns its error",
			sessionExpiry:  time.Now().Add(-time.Second),
			wantCalls:      1,
			wantErrElapsed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			helper := &hoauth2.HandleHelper{
				AccessTokenStrategy: &mockAccessTokenStrategy{},
				AccessTokenStorage:  &mockAccessTokenStorage{},
			}

			// session.New initialises the embedded JWT session; a bare
			// &session.Session{} has a nil one and panics on SetExpiresAt.
			sess := session.New("", "", "", session.UserClaims{})
			if !tt.sessionExpiry.IsZero() {
				sess.SetExpiresAt(oauth2.AccessToken, tt.sessionExpiry)
			}
			req := oauth2.NewAccessRequest(sess)

			calls := 0
			elapsed := func() error {
				calls++
				return errElapsed
			}

			err := issueBoundedAccessToken(
				context.Background(), helper, 15*time.Minute, req, oauth2.NewAccessResponse(), elapsed)

			assert.Equal(t, tt.wantCalls, calls)
			if tt.wantErrElapsed {
				require.ErrorIs(t, err, errElapsed)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// The WARN line for a refused authorization_details shape; a nil registry
// ignores the parameter and logs nothing.
//
//nolint:paralleltest // captures the process-global slog default
func TestTokenExchangeHandler_AuthorizationDetailsShapeLogs(t *testing.T) {
	logs := captureLogs(t)
	tj := newTestJWKS(t)
	run := func(withRegistry bool, details []string) error {
		h := newTestHandler(t, tj, 15*time.Minute)
		if withRegistry {
			h.authorizationDetailsRegistry = newDetailsRegistry(t, func(req authorizationdetails.Request) (authorizationdetails.Result, error) {
				return authorizationdetails.Result{Entries: req.Entries}, nil
			})
		}
		form := defaultFormValues(t, tj)
		form["authorization_details"] = details
		return h.HandleTokenEndpointRequest(context.Background(), newAccessRequest(t, defaultClient(), form))
	}

	for reason, details := range map[string][]string{"repeated": {"", ""}, "malformed": {"[{"}} {
		before := logs.String()
		require.Error(t, run(true, details))
		added := strings.TrimPrefix(logs.String(), before)
		assert.Equal(t, 1, strings.Count(added, `msg="authorization_details rejected"`))
		assert.Contains(t, added, "reason="+reason)
		assert.Contains(t, added, "client_id="+testAgentClientID)
	}

	before := logs.String()
	require.NoError(t, run(false, []string{"[{"}))
	assert.NotContains(t, strings.TrimPrefix(logs.String(), before), "authorization_details rejected")
}

// TestHandleTokenEndpointRequest_SPIFFEActor covers how a SPIFFE client's
// verified SPIFFE ID becomes the actor.
func TestHandleTokenEndpointRequest_SPIFFEActor(t *testing.T) {
	t.Parallel()

	const spiffeID = "spiffe://example.org/ns/default/agent"
	tj := newTestJWKS(t)
	newForm := func(t *testing.T, claims jwt.Claims, extra map[string]any) url.Values {
		t.Helper()
		return url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {tj.signToken(t, claims, extra)},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
			"resource":           {testIssuer},
		}
	}
	mayActExtra := func(sub string) map[string]any {
		extra := validExtraClaims()
		extra["may_act"] = map[string]any{"sub": sub}
		return extra
	}

	tests := []struct {
		name    string
		form    func(t *testing.T) url.Values
		wantErr error
		wantHas string
		check   func(t *testing.T, sess *session.Session)
	}{
		{
			name: "may_act naming the SPIFFE ID records it as act.sub and keeps the client ID",
			form: func(t *testing.T) url.Values {
				t.Helper()
				return newForm(t, validClaims(), mayActExtra(spiffeID))
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.Equal(t, map[string]any{"iss": testIssuer, "sub": spiffeID}, sess.JWTClaims.Extra["act"])
				assert.Equal(t, testAgentClientID, sess.JWTClaims.Extra["client_id"])
				assert.Equal(t, "user-123", sess.JWTClaims.Subject)
			},
		},
		{
			name: "may_act naming only the client ID is accepted and act.sub is still the SPIFFE ID",
			form: func(t *testing.T) url.Values {
				t.Helper()
				return newForm(t, validClaims(), mayActExtra(testAgentClientID))
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.Equal(t, map[string]any{"iss": testIssuer, "sub": spiffeID}, sess.JWTClaims.Extra["act"])
				assert.Equal(t, testAgentClientID, sess.JWTClaims.Extra["client_id"])
			},
		},
		{
			name: "may_act naming a sibling workload is rejected",
			form: func(t *testing.T) url.Values {
				t.Helper()
				return newForm(t, validClaims(), mayActExtra("spiffe://example.org/ns/default/agent-a"))
			},
			wantErr: oauth2.ErrInvalidGrant,
			wantHas: "does not authorize this client",
		},
		{
			name: "self-exchange adds no act hop and keeps the no-upstream-session marker",
			form: func(t *testing.T) url.Values {
				t.Helper()
				claims := validClaims()
				claims.Subject = spiffeID
				extra := validExtraClaims()
				extra[claimnames.NoUpstreamSessionKey] = true
				return newForm(t, claims, extra)
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.NotContains(t, sess.JWTClaims.Extra, "act")
				assert.Equal(t, true, sess.JWTClaims.Extra[claimnames.NoUpstreamSessionKey])
				assert.Equal(t, spiffeID, sess.JWTClaims.Subject)
				assert.Equal(t, testAgentClientID, sess.JWTClaims.Extra["client_id"])
			},
		},
		{
			name: "self-exchange with a self-naming actor_token still adds no act hop",
			form: func(t *testing.T) url.Values {
				t.Helper()
				claims := validClaims()
				claims.Subject = spiffeID
				extra := validExtraClaims()
				extra[claimnames.NoUpstreamSessionKey] = true
				form := newForm(t, claims, extra)
				form.Set("actor_token", tj.signToken(t, claims, extra))
				form.Set("actor_token_type", oauthproto.TokenTypeAccessToken)
				return form
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.NotContains(t, sess.JWTClaims.Extra, "act")
				assert.Equal(t, true, sess.JWTClaims.Extra[claimnames.NoUpstreamSessionKey])
				assert.Equal(t, spiffeID, sess.JWTClaims.Subject)
				assert.Equal(t, testAgentClientID, sess.JWTClaims.Extra["client_id"])
			},
		},
		{
			name: "exchanging an unmarked token whose subject is the caller adds an act hop and no marker",
			form: func(t *testing.T) url.Values {
				t.Helper()
				claims := validClaims()
				claims.Subject = spiffeID
				return newForm(t, claims, validExtraClaims())
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.Equal(t, map[string]any{"iss": testIssuer, "sub": spiffeID}, sess.JWTClaims.Extra["act"])
				assert.NotContains(t, sess.JWTClaims.Extra, claimnames.NoUpstreamSessionKey)
			},
		},
		{
			name: "re-exchanging its own delegated token appends a hop",
			form: func(t *testing.T) url.Values {
				t.Helper()
				extra := validExtraClaims()
				extra["act"] = map[string]any{"iss": testIssuer, "sub": spiffeID}
				return newForm(t, validClaims(), extra)
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.Equal(t, map[string]any{
					"iss": testIssuer, "sub": spiffeID,
					"act": map[string]any{"iss": testIssuer, "sub": spiffeID},
				}, sess.JWTClaims.Extra["act"])
			},
		},
		{
			name: "a self-issued token with the caller as subject and an act chain gets a hop",
			form: func(t *testing.T) url.Values {
				t.Helper()
				claims := validClaims()
				claims.Subject = spiffeID
				extra := validExtraClaims()
				extra[claimnames.NoUpstreamSessionKey] = true
				extra["act"] = map[string]any{"iss": testIssuer, "sub": "someone-else"}
				return newForm(t, claims, extra)
			},
			check: func(t *testing.T, sess *session.Session) {
				t.Helper()
				assert.Equal(t, map[string]any{
					"iss": testIssuer, "sub": spiffeID,
					"act": map[string]any{"iss": testIssuer, "sub": "someone-else"},
				}, sess.JWTClaims.Extra["act"])
				assert.NotContains(t, sess.JWTClaims.Extra, claimnames.NoUpstreamSessionKey,
					"a token that gets a hop must not carry the subject token's marker")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := spiffetest.AuthenticatedClient(t,
				spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(spiffeID),
				spiffetest.WithResources(testIssuer))
			req := newAccessRequest(t, client, tt.form(t))

			err := newTestHandler(t, tj, time.Hour).HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, tt.wantHas)
				return
			}
			require.NoError(t, err)
			tt.check(t, req.GetSession().(*session.Session))
		})
	}
}

// TestIsSelfExchange covers each condition of isSelfExchange on its own.
func TestIsSelfExchange(t *testing.T) {
	t.Parallel()

	const spiffeID = "spiffe://example.org/ns/default/agent"
	spiffeClient := spiffetest.AuthenticatedClient(t,
		spiffetest.WithID(testAgentClientID), spiffetest.WithSPIFFEID(spiffeID))
	selfClaims := func(mutate func(*ValidatedClaims)) *ValidatedClaims {
		claims := &ValidatedClaims{
			Subject:  spiffeID,
			ClientID: testAgentClientID,
			Extra:    map[string]any{claimnames.NoUpstreamSessionKey: true},
		}
		if mutate != nil {
			mutate(claims)
		}
		return claims
	}

	tests := []struct {
		name   string
		client oauth2.Client
		actor  string
		claims *ValidatedClaims
		want   bool
	}{
		{name: "own marked client_credentials token", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(nil), want: true},
		{name: "client that is not a SPIFFE client", client: defaultClient(), actor: spiffeID,
			claims: selfClaims(nil)},
		{name: "actor is not the SPIFFE ID", client: spiffeClient, actor: testAgentClientID,
			claims: selfClaims(nil)},
		{name: "subject token from an external issuer", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.ExternalIssuer = testExternalIssuer })},
		{name: "subject is not the actor even with the marker", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.Subject = "user-123" })},
		{name: "subject token issued to another client ID", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.ClientID = "other-client" })},
		{name: "subject token has a prior act chain", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) {
				c.Extra["act"] = map[string]any{"iss": testIssuer, "sub": spiffeID}
			})},
		// A JSON-null act asserts no delegation, the same reading buildActClaim
		// gives it, so it does not block a self-exchange.
		{name: "JSON-null act counts as no act", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.Extra["act"] = nil }), want: true},
		{name: "marker missing", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { delete(c.Extra, claimnames.NoUpstreamSessionKey) })},
		{name: "marker false", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.Extra[claimnames.NoUpstreamSessionKey] = false })},
		{name: "marker is the string true, not a boolean", client: spiffeClient, actor: spiffeID,
			claims: selfClaims(func(c *ValidatedClaims) { c.Extra[claimnames.NoUpstreamSessionKey] = "true" })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isSelfExchange(tt.claims, tt.client, tt.actor))
		})
	}
}

// TestHandleTokenEndpointRequest_LogsAuthenticationMethodForSPIFFEClients
// proves the debug line names the authentication method only for SPIFFE clients.
//
//nolint:paralleltest // Mutates the process-global slog default; parallel execution could race unrelated log assertions.
func TestHandleTokenEndpointRequest_LogsAuthenticationMethodForSPIFFEClients(t *testing.T) {
	var logs bytes.Buffer
	oldDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(oldDefault) })

	tj := newTestJWKS(t)
	extra := validExtraClaims()
	extra["may_act"] = map[string]any{"sub": "spiffe://example.org/workload/test"}
	form := func() url.Values {
		return url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {tj.signToken(t, validClaims(), extra)},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
			"resource":           {testIssuer},
		}
	}

	spiffeClient := spiffetest.AuthenticatedClient(t,
		spiffetest.WithID(testAgentClientID), spiffetest.WithResources(testIssuer),
		spiffetest.WithAuthMethod(spiffeauth.SPIFFEAuthenticationMethodX509))
	require.NoError(t, newTestHandler(t, tj, time.Hour).HandleTokenEndpointRequest(
		context.Background(), newAccessRequest(t, spiffeClient, form())))
	assert.Equal(t, 1, strings.Count(logs.String(), "Token exchange request validated"))
	assert.Contains(t, logs.String(), `"authentication_method":"spiffe_x509"`)

	logs.Reset()
	extra["may_act"] = map[string]any{"sub": testAgentClientID}
	require.NoError(t, newTestHandler(t, tj, time.Hour).HandleTokenEndpointRequest(
		context.Background(), newAccessRequest(t, defaultClient(), form())))
	assert.Equal(t, 1, strings.Count(logs.String(), "Token exchange request validated"))
	assert.NotContains(t, logs.String(), "authentication_method")
}
