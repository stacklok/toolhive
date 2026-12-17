// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	actorTestIssuer        = "https://auth.example.com"
	actorTestSPIFFEID      = "spiffe://example.org/ns/prod/sa/agent"
	actorTestAssociationID = "spiffe-association"
	actorTestUser          = "user-1"
	actorTestClaimedClient = "claimed-client"
)

// actorTestSPIFFEClient returns an authenticated SPIFFE client of the
// association actorTestAssociationID for the workload actorTestSPIFFEID.
func actorTestSPIFFEClient(t *testing.T) *registration.AuthenticatedSPIFFEClient {
	t.Helper()
	static, err := registration.NewSPIFFEClient(actorTestAssociationID,
		[]string{oauthproto.GrantTypeClientCredentials, oauthproto.GrantTypeTokenExchange},
		[]string{"openid"}, []string{"https://resource.example.com"})
	require.NoError(t, err)
	client, err := registration.NewAuthenticatedSPIFFEClient(static, spiffeid.RequireFromString(actorTestSPIFFEID),
		spiffeauth.SPIFFEAuthenticationMethodJWT, time.Now().Add(time.Hour))
	require.NoError(t, err)
	return client
}

// actorTestTrail returns the audit of a token request for grantType that
// claims actorTestClaimedClient, with replacedClient, which may be nil.
func actorTestTrail(t *testing.T, grantType string, replacedClient *server.ReplacedClient) tokenAudit {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token",
		strings.NewReader(url.Values{"client_id": {actorTestClaimedClient}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, req.ParseForm())
	return tokenAudit{req: req, grantType: grantType, issuer: actorTestIssuer, replacedClient: replacedClient}
}

// actorTestRequest returns an access request through client, which may be
// nil, whose session names subject with the no-upstream-session marker set to
// noUpstream.
func actorTestRequest(client oauth2.Client, subject string, noUpstream bool) oauth2.AccessRequester {
	sess := session.New(subject, "", "", session.UserClaims{})
	if noUpstream {
		sess.JWTClaims.Extra[claimnames.NoUpstreamSessionKey] = true
	}
	request := oauth2.NewAccessRequest(sess)
	request.Client = client
	return request
}

func spiffeServiceAccount(clientID string) coreaudit.Actor {
	return coreaudit.NewServiceAccountActor(actorTestSPIFFEID,
		coreaudit.WithActorIssuer(actorTestIssuer), coreaudit.WithActorClientID(clientID))
}

// TestTokenAudit_SPIFFEActors pins that a SPIFFE workload is named by its
// SPIFFE ID, the sub of the tokens it gets, as a service account acting
// through its association's client id: for client_credentials, and for a
// token exchange of its own token. Any other exchange, or a jwt-bearer grant
// that also marks its token, keeps the user actor.
func TestTokenAudit_SPIFFEActors(t *testing.T) {
	t.Parallel()
	spiffeClient := actorTestSPIFFEClient(t)
	otherClient := &oauth2.DefaultClient{ID: "confidential-client"}
	user := func(sub, clientID string) coreaudit.Actor { return authaudit.UserActor(sub, actorTestIssuer, clientID) }

	tests := []struct {
		name      string
		grantType string
		request   oauth2.AccessRequester
		want      coreaudit.Actor
	}{
		{
			name:      "SPIFFE client_credentials",
			grantType: oauthproto.GrantTypeClientCredentials,
			request:   actorTestRequest(spiffeClient, actorTestSPIFFEID, true),
			want:      spiffeServiceAccount(actorTestAssociationID),
		},
		{
			name:      "other client_credentials client",
			grantType: oauthproto.GrantTypeClientCredentials,
			request:   actorTestRequest(otherClient, "", false),
			want:      coreaudit.NewServiceAccountActor("confidential-client"),
		},
		{
			name:      "SPIFFE self-exchange",
			grantType: oauthproto.GrantTypeTokenExchange,
			request:   actorTestRequest(spiffeClient, actorTestSPIFFEID, true),
			want:      spiffeServiceAccount(actorTestAssociationID),
		},
		{
			name:      "SPIFFE client exchanging a user's token",
			grantType: oauthproto.GrantTypeTokenExchange,
			request:   actorTestRequest(spiffeClient, actorTestUser, false),
			want:      user(actorTestUser, actorTestAssociationID),
		},
		{
			name:      "SPIFFE subject without the no-upstream marker",
			grantType: oauthproto.GrantTypeTokenExchange,
			request:   actorTestRequest(spiffeClient, actorTestSPIFFEID, false),
			want:      user(actorTestSPIFFEID, actorTestAssociationID),
		},
		{
			name:      "jwt-bearer marks its token but is not an exchange",
			grantType: oauthproto.GrantTypeJWTBearer,
			request:   actorTestRequest(spiffeClient, actorTestSPIFFEID, true),
			want:      user(actorTestSPIFFEID, actorTestAssociationID),
		},
		{
			name:      "exchange by a non-SPIFFE client",
			grantType: oauthproto.GrantTypeTokenExchange,
			request:   actorTestRequest(otherClient, actorTestSPIFFEID, true),
			want:      user(actorTestSPIFFEID, "confidential-client"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			trail := actorTestTrail(t, tt.grantType, nil)
			assert.Equal(t, tt.want, trail.actor(tt.request), "actor of a post-acceptance event")

			// The success event reads the same facts from the issued token.
			claims := jwt.MapClaims{}
			if sess, ok := tt.request.GetSession().(*session.Session); ok {
				if sub := sess.JWTClaims.Subject; sub != "" {
					claims["sub"] = sub
				}
				for k, v := range sess.JWTClaims.Extra {
					claims[k] = v
				}
			}
			assert.Equal(t, tt.want, trail.issuedActor(tt.request, claims), "actor of the success event")
		})
	}
}

// TestTokenAudit_RequestErrorActor pins the actor of a refusal the provider's
// NewAccessRequest returned: the caller the server had verified by then, and
// the anonymous actor, naming the claimed client, when it had verified none.
func TestTokenAudit_RequestErrorActor(t *testing.T) {
	t.Parallel()
	spiffeClient := actorTestSPIFFEClient(t)
	confidential := &oauth2.DefaultClient{ID: "confidential-client"}
	public := &oauth2.DefaultClient{ID: "public-client", Public: true}
	replaced := func(id string) *server.ReplacedClient {
		ctx, record := server.ContextWithReplacedClient(context.Background())
		server.RecordReplacedClient(ctx, id)
		return record
	}
	anonymous := func(clientID string) coreaudit.Actor {
		return coreaudit.NewAnonymousActor(coreaudit.WithActorClientID(clientID))
	}

	tests := []struct {
		name           string
		grantType      string
		request        oauth2.AccessRequester
		replacedClient *server.ReplacedClient
		want           coreaudit.Actor
	}{
		{
			name:      "no access request",
			grantType: oauthproto.GrantTypeAuthorizationCode,
			want:      anonymous(actorTestClaimedClient),
		},
		{
			name:      "no authenticated client",
			grantType: oauthproto.GrantTypeAuthorizationCode,
			request:   actorTestRequest(nil, "", false),
			want:      anonymous(actorTestClaimedClient),
		},
		{
			name:      "public client proves nothing",
			grantType: oauthproto.GrantTypeAuthorizationCode,
			request:   actorTestRequest(public, "", false),
			want:      anonymous("public-client"),
		},
		{
			name:      "confidential client",
			grantType: oauthproto.GrantTypeAuthorizationCode,
			request:   actorTestRequest(confidential, "", false),
			want:      coreaudit.NewServiceAccountActor("confidential-client"),
		},
		{
			// authorization_code loads the stored session before PKCE, so
			// its subject is never read for a refusal.
			name:      "authorization_code session is not read",
			grantType: oauthproto.GrantTypeAuthorizationCode,
			request:   actorTestRequest(public, actorTestUser, false),
			want:      anonymous("public-client"),
		},
		{
			name:      "SPIFFE client",
			grantType: oauthproto.GrantTypeClientCredentials,
			request:   actorTestRequest(spiffeClient, "", false),
			want:      spiffeServiceAccount(actorTestAssociationID),
		},
		{
			// The provider sets a refresh token's session only once the token
			// and its client binding pass, so a later refusal is the user's.
			name:      "refresh_token with a verified session",
			grantType: oauthproto.GrantTypeRefreshToken,
			request:   actorTestRequest(public, actorTestUser, false),
			want:      authaudit.UserActor(actorTestUser, actorTestIssuer, "public-client"),
		},
		{
			name:      "refresh_token refused before the session was set",
			grantType: oauthproto.GrantTypeRefreshToken,
			request:   actorTestRequest(public, "", false),
			want:      anonymous("public-client"),
		},
		{
			name:           "replaced client recorded as authenticated",
			grantType:      oauthproto.GrantTypeJWTBearer,
			request:        actorTestRequest(&oauth2.DefaultClient{ID: "synthetic:jwt-bearer-x", Public: true}, "", false),
			replacedClient: replaced("confidential-client"),
			want:           coreaudit.NewServiceAccountActor("confidential-client"),
		},
		{
			name:           "replaced client recorded as none",
			grantType:      oauthproto.GrantTypeJWTBearer,
			request:        actorTestRequest(&oauth2.DefaultClient{ID: "synthetic:jwt-bearer-x", Public: true}, "", false),
			replacedClient: replaced(""),
			want:           anonymous(actorTestClaimedClient),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			trail := actorTestTrail(t, tt.grantType, tt.replacedClient)
			assert.Equal(t, tt.want, trail.requestErrorActor(tt.request))
		})
	}
}

// TestTokenAudit_AccessErrorDelegation pins that a token exchange refused
// after the grant handler built its session carries the delegation chain of
// that session's act claim, and that no other event does.
func TestTokenAudit_AccessErrorDelegation(t *testing.T) {
	t.Parallel()
	withAct := func() oauth2.AccessRequester {
		request := actorTestRequest(&oauth2.DefaultClient{ID: "agent"}, actorTestUser, false)
		sess, _ := request.GetSession().(*session.Session)
		sess.JWTClaims.Extra["act"] = map[string]any{"sub": "agent"}
		return request
	}

	exchange := actorTestTrail(t, oauthproto.GrantTypeTokenExchange, nil)
	exchange.eventType = authaudit.EventTypeTokenExchange
	chain := exchange.sessionDelegation(withAct())
	require.NotNil(t, chain)
	require.Len(t, chain.Chain, 1)
	assert.Equal(t, "agent", chain.Chain[0].Subject)

	assert.Nil(t, exchange.sessionDelegation(actorTestRequest(nil, actorTestUser, false)), "a session without act")
	assert.Nil(t, exchange.sessionDelegation(nil), "no access request")

	issue := actorTestTrail(t, oauthproto.GrantTypeJWTBearer, nil)
	issue.eventType = authaudit.EventTypeTokenIssue
	assert.Nil(t, issue.sessionDelegation(withAct()), "only a token exchange event carries a delegation")
}
