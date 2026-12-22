// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package clientcredentials

import (
	"cmp"
	"context"
	"net/url"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/internal/spiffetest"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	spiffeauth "github.com/stacklok/toolhive/pkg/authserver/spiffe"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	testResource = "https://resource.example.com"
	testSPIFFEID = "spiffe://example.org/workload/concrete"
)

// recordingHandler stands in for Fosite's stock handler; no gomock mock of
// oauth2.TokenEndpointHandler exists in the repo.
type recordingHandler struct {
	called, populated bool
	// lifespan, when set, is the access-token lifetime the stand-in stamps on
	// the session as the stock handler does.
	lifespan time.Duration
}

func (*recordingHandler) GrantTypesSupported(context.Context) []string              { return nil }
func (*recordingHandler) CodeChallengeMethodsSupported(context.Context) []string    { return nil }
func (*recordingHandler) IDTokenSigningAlgValuesSupported(context.Context) []string { return nil }
func (*recordingHandler) RFC8693TokenTypesSupported(context.Context) []string       { return nil }
func (*recordingHandler) CanHandleTokenEndpointRequest(context.Context, oauth2.AccessRequester) bool {
	return true
}
func (*recordingHandler) CanSkipClientAuth(context.Context, oauth2.AccessRequester) bool {
	return false
}
func (h *recordingHandler) HandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) error {
	h.called = true
	if h.lifespan > 0 {
		requester.GetSession().SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(h.lifespan))
	}
	return nil
}
func (h *recordingHandler) PopulateTokenEndpointResponse(context.Context, oauth2.AccessRequester, oauth2.AccessResponder) error {
	h.populated = true
	return nil
}

// clientOpts describes a SPIFFE client for tests; zero fields take defaults
// (client_credentials grant, openid scope, testResource, JWT method).
type clientOpts struct {
	clientID  string
	spiffeID  string
	grants    []string
	scopes    []string
	resources []string
	method    spiffeauth.SPIFFEAuthenticationMethod
	expiry    time.Time
	// unwrapped returns the static client without the authenticated principal.
	unwrapped bool
}

func newClient(t *testing.T, o clientOpts) oauth2.Client {
	t.Helper()

	opts := []spiffetest.Option{
		spiffetest.WithID(cmp.Or(o.clientID, "client")),
		spiffetest.WithSPIFFEID(cmp.Or(o.spiffeID, testSPIFFEID)),
		spiffetest.WithAuthMethod(cmp.Or(o.method, spiffeauth.SPIFFEAuthenticationMethodJWT)),
		spiffetest.WithGrantTypes(orDefault(o.grants, oauthproto.GrantTypeClientCredentials)...),
		spiffetest.WithScopes(orDefault(o.scopes, "openid")...),
		spiffetest.WithResources(orDefault(o.resources, testResource)...),
	}
	if !o.expiry.IsZero() {
		opts = append(opts, spiffetest.WithCredentialExpiry(o.expiry))
	}
	if o.unwrapped {
		return spiffetest.Client(t, opts...)
	}
	return spiffetest.AuthenticatedClient(t, opts...)
}

// orDefault returns v, or def when v is nil; a non-nil empty slice is kept.
func orDefault(v []string, def ...string) []string {
	if v == nil {
		return def
	}
	return v
}

func TestHandlerHandleTokenEndpointRequest(t *testing.T) {
	t.Parallel()

	ccGrant := oauth2.Arguments{oauthproto.GrantTypeClientCredentials}
	defaultClient := clientOpts{}
	oneResource := url.Values{"resource": {testResource}}

	tests := []struct {
		name      string
		grants    oauth2.Arguments
		client    oauth2.Client
		form      url.Values
		scopes    oauth2.Arguments
		wantError error
		wantHint  string
		check     func(*testing.T, *oauth2.AccessRequest)
	}{
		{
			name:   "exact grant creates SPIFFE subject session",
			grants: ccGrant,
			client: newClient(t, defaultClient),
			form:   oneResource,
			scopes: oauth2.Arguments{"openid"},
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				sess, ok := req.GetSession().(*session.Session)
				require.True(t, ok)
				assert.Equal(t, testSPIFFEID, sess.JWTClaims.Subject)
				assert.Equal(t, "client", sess.JWTClaims.Extra[session.ClientIDClaimKey])
				assert.Equal(t, oauth2.Arguments{"openid"}, req.GetGrantedScopes())
				assert.Equal(t, oauth2.Arguments{testResource}, req.GetGrantedAudience())
			},
		},
		{
			name:   "omitted scope grants none",
			grants: ccGrant,
			client: newClient(t, defaultClient),
			form:   oneResource,
			check: func(t *testing.T, req *oauth2.AccessRequest) {
				t.Helper()
				assert.Empty(t, req.GetGrantedScopes())
			},
		},
		{
			name:      "excess scope is invalid scope",
			grants:    ccGrant,
			client:    newClient(t, defaultClient),
			form:      oneResource,
			scopes:    oauth2.Arguments{"admin"},
			wantError: oauth2.ErrInvalidScope,
			wantHint:  "is not permitted for this client",
		},
		{
			name:      "ordinary confidential client is unauthorized",
			grants:    ccGrant,
			client:    &oauth2.DefaultClient{ID: "client", Public: false},
			form:      oneResource,
			wantError: oauth2.ErrUnauthorizedClient,
			wantHint:  "only to clients authenticated with a SPIFFE credential",
		},
		{
			name:      "unwrapped static SPIFFE client is unauthorized",
			grants:    ccGrant,
			client:    newClient(t, clientOpts{unwrapped: true}),
			form:      oneResource,
			wantError: oauth2.ErrUnauthorizedClient,
			wantHint:  "only to clients authenticated with a SPIFFE credential",
		},
		{
			name:      "association without client_credentials is unauthorized",
			grants:    ccGrant,
			client:    newClient(t, clientOpts{grants: []string{oauthproto.GrantTypeTokenExchange}}),
			form:      oneResource,
			wantError: oauth2.ErrUnauthorizedClient,
			wantHint:  "not permitted to use the client_credentials grant",
		},
		{
			name:      "grant check precedes scope check",
			grants:    ccGrant,
			client:    newClient(t, clientOpts{grants: []string{oauthproto.GrantTypeTokenExchange}}),
			form:      oneResource,
			scopes:    oauth2.Arguments{"admin"},
			wantError: oauth2.ErrUnauthorizedClient,
			wantHint:  "not permitted to use the client_credentials grant",
		},
		{
			name:      "client credentials plus another grant is declined",
			grants:    oauth2.Arguments{oauthproto.GrantTypeClientCredentials, oauthproto.GrantTypeTokenExchange},
			client:    newClient(t, defaultClient),
			form:      oneResource,
			wantError: oauth2.ErrUnknownRequest,
		},
		{
			name:      "other grant is declined",
			grants:    oauth2.Arguments{oauthproto.GrantTypeTokenExchange},
			client:    newClient(t, defaultClient),
			form:      oneResource,
			wantError: oauth2.ErrUnknownRequest,
		},
		{
			name:      "missing resource is invalid target",
			grants:    ccGrant,
			client:    newClient(t, defaultClient),
			wantError: server.ErrInvalidTarget,
			wantHint:  "Exactly one resource parameter is required",
		},
		{
			name:      "audience only is invalid target",
			grants:    ccGrant,
			client:    newClient(t, defaultClient),
			form:      url.Values{"audience": {testResource}},
			wantError: server.ErrInvalidTarget,
			wantHint:  "audience parameter is not accepted",
		},
		{
			name:      "unauthorized resource is invalid target",
			grants:    ccGrant,
			client:    newClient(t, defaultClient),
			form:      url.Values{"resource": {"https://other.example.com"}},
			wantError: server.ErrInvalidTarget,
			wantHint:  "must exactly match a permitted resource",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stock := &recordingHandler{}
			req := oauth2.NewAccessRequest(&session.Session{})
			req.GrantTypes, req.Client, req.Form, req.RequestedScope = tt.grants, tt.client, tt.form, tt.scopes
			handler := &Handler{stock: stock, allowedAudiences: []string{testResource}}
			err := handler.HandleTokenEndpointRequest(context.Background(), req)
			if tt.wantError != nil {
				require.ErrorIs(t, err, tt.wantError)
				assert.Contains(t, oauth2.ErrorToRFC6749Error(err).HintField, tt.wantHint)
				assert.False(t, stock.called)
				return
			}
			require.NoError(t, err)
			assert.True(t, stock.called)
			tt.check(t, req)
		})
	}
}

func TestHandlerPopulateTokenEndpointResponse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		grants     oauth2.Arguments
		wantError  error
		wantCalled bool
	}{
		{
			name:       "client_credentials delegates to the stock handler",
			grants:     oauth2.Arguments{oauthproto.GrantTypeClientCredentials},
			wantCalled: true,
		},
		{
			name:      "other grant is declined without calling the stock handler",
			grants:    oauth2.Arguments{oauthproto.GrantTypeTokenExchange},
			wantError: oauth2.ErrUnknownRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stock := &recordingHandler{}
			req := oauth2.NewAccessRequest(session.New(testSPIFFEID, "", "client", session.UserClaims{}))
			req.GrantTypes = tt.grants
			err := (&Handler{stock: stock}).PopulateTokenEndpointResponse(context.Background(), req, oauth2.NewAccessResponse())
			if tt.wantError != nil {
				require.ErrorIs(t, err, tt.wantError)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantCalled, stock.populated)
		})
	}
}

func TestHandlerCapsAccessTokenAtCredentialExpiry(t *testing.T) {
	t.Parallel()

	const lifespan = time.Hour
	tests := []struct {
		name string
		// credentialIn is the credential's remaining validity.
		credentialIn time.Duration
		// wantExpiresIn is the expected access-token lifetime, within a few seconds.
		wantExpiresIn time.Duration
		wantError     bool
	}{
		{name: "credential sooner than the access-token lifespan caps the token", credentialIn: 5 * time.Minute, wantExpiresIn: 5 * time.Minute},
		{name: "credential outliving the access-token lifespan leaves the lifespan", credentialIn: 24 * time.Hour, wantExpiresIn: lifespan},
		{name: "expired credential is refused", credentialIn: -time.Second, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stock := &recordingHandler{lifespan: lifespan}
			req := oauth2.NewAccessRequest(&session.Session{})
			req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeClientCredentials}
			req.Client = newClient(t, clientOpts{expiry: time.Now().Add(tt.credentialIn)})
			req.Form = url.Values{"resource": {testResource}}
			handler := &Handler{stock: stock, allowedAudiences: []string{testResource}}

			err := handler.HandleTokenEndpointRequest(context.Background(), req)

			if tt.wantError {
				require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
				assert.Equal(t, "The client credential has expired.", oauth2.ErrorToRFC6749Error(err).HintField)
				return
			}
			require.NoError(t, err)
			assert.InDelta(t, tt.wantExpiresIn.Seconds(),
				time.Until(req.GetSession().GetExpiresAt(oauth2.AccessToken)).Seconds(), 5)
		})
	}
}

func TestHandlerPopulateRefusesElapsedSessionExpiry(t *testing.T) {
	t.Parallel()

	stock := &recordingHandler{}
	sess := session.New(testSPIFFEID, "", "client", session.UserClaims{})
	sess.SetExpiresAt(oauth2.AccessToken, time.Now().Add(-time.Second))
	req := oauth2.NewAccessRequest(sess)
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeClientCredentials}

	err := (&Handler{stock: stock}).PopulateTokenEndpointResponse(context.Background(), req, oauth2.NewAccessResponse())

	require.ErrorIs(t, err, oauth2.ErrInvalidGrant)
	assert.False(t, stock.populated)
}
