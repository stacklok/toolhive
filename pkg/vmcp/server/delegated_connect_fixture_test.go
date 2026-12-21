// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/toolcalldetails"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	vmcpclient "github.com/stacklok/toolhive/pkg/vmcp/client"
	"github.com/stacklok/toolhive/pkg/vmcp/codemode"
	"github.com/stacklok/toolhive/pkg/vmcp/server"
)

const (
	// The identity provider signs users in. The provider is the upstream the
	// connect link connects, and the backend is the vMCP server that needs it,
	// named differently so the elicitation message shows which is which.
	connectIdentityProvider = "company-idp"
	connectProvider         = "acme-crm"
	connectBackendID        = "crm-backend"
	connectBackendTool      = "crm_lookup"

	connectUserSubject    = "idp-subject-of-alice"
	connectOtherSubject   = "idp-subject-of-bob"
	connectUnknownSubject = "idp-subject-of-nobody"
	connectProviderSub    = "crm-account-of-alice"

	connectAccessToken  = "crm-access-token"
	connectRefreshToken = "crm-refresh-token"
)

// fakeOAuthProvider is a plain OAuth 2.0 provider: no login page, authorize
// redirects straight back with a code, and the token endpoint answers with the
// configured tokens. A test flips its fields to make the user cancel at the
// authorize step or the token endpoint fail.
type fakeOAuthProvider struct {
	server *httptest.Server

	tokens atomic.Pointer[fakeTokenPair]
	// cancel makes authorize redirect back with error=access_denied.
	cancel atomic.Bool
	// failToken makes the token endpoint answer with this status; 0 is healthy.
	failToken atomic.Int32
}

type fakeTokenPair struct{ access, refresh string }

func newFakeOAuthProvider(t *testing.T) *fakeOAuthProvider {
	t.Helper()
	p := &fakeOAuthProvider{}
	p.tokens.Store(&fakeTokenPair{access: connectAccessToken, refresh: connectRefreshToken})
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		redirect, err := url.Parse(r.URL.Query().Get("redirect_uri"))
		if err != nil || redirect.Host == "" {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		q := redirect.Query()
		q.Set("state", r.URL.Query().Get("state"))
		if p.cancel.Load() {
			q.Set("error", "access_denied")
		} else {
			q.Set("code", "crm-code")
		}
		redirect.RawQuery = q.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if status := p.failToken.Load(); status != 0 {
			w.WriteHeader(int(status))
			_, _ = io.WriteString(w, `{"error":"server_error"}`)
			return
		}
		tokens := p.tokens.Load()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tokens.access, "refresh_token": tokens.refresh, "token_type": "Bearer", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": connectProviderSub})
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

// connectFixture is an embedded auth server with an identity provider and a
// connectable provider upstream, served next to vMCP on one HTTP server, and a
// vMCP in front of a backend whose provider the user has not connected.
type connectFixture struct {
	as       *runner.EmbeddedAuthServer
	stor     storage.UpstreamTokenStorage
	raw      *storage.MemoryStorage
	issuer   string
	identity *mockoidc.MockOIDC
	provider *fakeOAuthProvider
	backend  *credentialBackend
	handler  http.Handler
}

// connectFixtureOpts selects the arrangement of a connectFixture.
type connectFixtureOpts struct {
	// answerer replaces the default connect answerer.
	answerer vmcp.ConnectAnswerer
	// fault makes the provider's credential read fail with this error.
	fault error
	// faultOn, when set with fault, makes the failure follow the flag instead
	// of being permanent.
	faultOn *atomic.Bool
	// codeMode turns code mode on.
	codeMode *codemode.Config
	// uncached turns the server's capability cache off, so a change of
	// credentials shows in the next view.
	uncached bool
}

func newConnectFixture(t *testing.T, o connectFixtureOpts) *connectFixture {
	t.Helper()
	f := &connectFixture{provider: newFakeOAuthProvider(t)}

	idp, err := mockoidc.Run()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, idp.Shutdown()) })
	f.identity = idp

	// The issuer has to be known before the auth server is built, and the
	// auth server's routes are served by the vMCP handler built after it.
	front := httptest.NewUnstartedServer(nil)
	f.issuer = "http://" + front.Listener.Addr().String()

	idpCfg := idp.Config()
	secretFile := filepath.Join(t.TempDir(), "idp-secret")
	require.NoError(t, os.WriteFile(secretFile, []byte(idpCfg.ClientSecret), 0o600))
	raw := storage.NewMemoryStorage()
	t.Cleanup(func() { assert.NoError(t, raw.Close()) })
	cfg := &authserver.RunConfig{
		SchemaVersion: authserver.CurrentSchemaVersion, Issuer: f.issuer, AllowedAudiences: []string{credentialAudience},
		Upstreams: []authserver.UpstreamRunConfig{
			{
				Name: connectIdentityProvider, Type: authserver.UpstreamProviderTypeOIDC,
				OIDCConfig: &authserver.OIDCUpstreamRunConfig{
					IssuerURL: idp.Issuer(), ClientID: idpCfg.ClientID, ClientSecretFile: secretFile, RedirectURI: f.issuer + "/oauth/callback",
					Scopes: []string{"openid", "profile", "email"}, AllowPrivateIPs: true, InsecureAllowHTTP: true,
				},
			},
			{
				Name: connectProvider, Type: authserver.UpstreamProviderTypeOAuth2,
				OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
					AuthorizationEndpoint: f.provider.server.URL + "/authorize", TokenEndpoint: f.provider.server.URL + "/token",
					ClientID: "crm-client", RedirectURI: f.issuer + "/oauth/callback/" + connectProvider,
					UserInfo: &authserver.UserInfoRunConfig{
						EndpointURL:  f.provider.server.URL + "/userinfo",
						FieldMapping: &authserver.UserInfoFieldMappingRunConfig{SubjectFields: []string{"sub"}},
					},
					AllowPrivateIPs: true, InsecureAllowHTTP: true,
				},
			},
		},
	}
	f.as, err = runner.NewEmbeddedAuthServerWithStorage(t.Context(), cfg, raw, runner.WithUserKeyedUpstreamStorage(), runner.WithConnectEntryPoint())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.as.Close()) })
	f.stor = f.as.IDPTokenStorage()

	// Alice and Bob signed in at the identity provider before, so their links
	// are as their first sign-in left them. The stranger has none.
	f.raw = raw
	f.seedUser(t, credentialUser, connectUserSubject)
	f.seedUser(t, credentialOther, connectOtherSubject)

	f.backend = newCredentialBackend(t, connectProvider, connectBackendTool)
	f.backend.backend.ID, f.backend.backend.Name = connectBackendID, connectBackendID

	readerStore := f.stor
	if o.fault != nil {
		readerStore = &credentialReadFault{UpstreamTokenStorage: f.stor, provider: connectProvider, on: o.faultOn, cause: o.fault}
	}
	reader := upstreamtoken.NewInProcessService(readerStore, f.as.UpstreamTokenRefresher())
	incoming := credentialIncoming(t, f.as, reader, f.issuer, f.issuer)
	strategy := strategies.NewUpstreamInjectStrategy(strategies.WithUserCredentialReader(reader))
	outgoing := vmcpauth.NewDefaultOutgoingAuthRegistry()
	require.NoError(t, outgoing.RegisterStrategy(strategy.Name(), strategy))
	client, err := vmcpclient.NewHTTPBackendClient(outgoing)
	require.NoError(t, err)
	resolver, err := aggregator.NewPriorityConflictResolver([]string{connectBackendID})
	require.NoError(t, err)
	view := aggregator.NewDefaultAggregator(client, resolver, nil, nil, aggregator.WithSignInTools(nil))
	mutate := func(c *server.Config) {
		c.AuthServer = f.as
		c.ConnectAnswerer = o.answerer
		c.CodeModeConfig = o.codeMode
		if o.uncached {
			server.DisableCapabilityCache(c)
		}
	}
	_, f.handler = newCredentialServerConfigured(t, mutate, incoming, strategy, view, f.backend.backend)

	front.Config.Handler = f.handler
	front.Start()
	t.Cleanup(func() {
		front.CloseClientConnections()
		front.Close()
	})
	return f
}

// rpc returns a client with a delegated token for the seeded user. On Modern
// it declares elicitation.url.
func (f *connectFixture) rpc(t *testing.T, version string) credentialRPC {
	t.Helper()
	claims := delegatedClaims()
	claims["nonce"] = fmt.Sprint(credentialRequestID.Add(1))
	return credentialRPC{
		handler: f.handler, token: signCredentialToken(t, f.as, f.issuer, claims), version: version,
		caps: urlCaps,
	}
}

func (*connectFixture) signInTool() string { return connectBackendID + "_sign_in" }

// seedUser creates a user whose identity-provider link is as a first sign-in
// at the identity provider left it: stamped with the provider's issuer and
// subject claim.
func (f *connectFixture) seedUser(t *testing.T, userID, subject string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, f.raw.CreateUser(t.Context(), &storage.User{ID: userID, CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, f.raw.CreateProviderIdentity(t.Context(), &storage.ProviderIdentity{
		UserID: userID, ProviderID: connectIdentityProvider, ProviderSubject: subject,
		Issuer: f.identity.Issuer(), SubjectClaim: "sub", LinkedAt: now, LastUsedAt: now,
	}))
}

// userRow returns the stored credential of the user for the provider.
func (f *connectFixture) userRow(t *testing.T, userID string) (*storage.UpstreamTokens, error) {
	t.Helper()
	return f.stor.GetUpstreamTokens(identity.WithCanonicalUser(t.Context(), userID), "", connectProvider)
}

// seedRow stores tokens as the signed-in test user's credential for the provider.
func (f *connectFixture) seedRow(t *testing.T, tokens *storage.UpstreamTokens) {
	t.Helper()
	row := *tokens
	row.UserID = credentialUser
	require.NoError(t, f.stor.StoreUpstreamTokens(identity.WithCanonicalUser(t.Context(), credentialUser), "",
		connectProvider, &row))
}

// boundRPC returns a Modern client whose token is bound to the one request
// that details describe.
func (f *connectFixture) boundRPC(t *testing.T, details map[string]any) credentialRPC {
	t.Helper()
	details["type"] = toolcalldetails.Type
	claims := delegatedClaims()
	claims["jti"] = fmt.Sprintf("bound-%d", credentialRequestID.Add(1))
	claims["authorization_details"] = []any{details}
	return credentialRPC{handler: f.handler, version: mcpparser.MCPVersionModern,
		token: signCredentialToken(t, f.as, f.issuer, claims), caps: urlCaps}
}

// requireBackendUntouched runs call and fails if the backend received any
// request while it ran.
func requireBackendUntouched(t *testing.T, b *credentialBackend, call func()) {
	t.Helper()
	before := len(b.headers())
	call()
	require.Equal(t, before, len(b.headers()), "the call must not reach the backend")
}

// followConnectLink opens link in a fresh browser that signs in at the identity
// provider as browserSubject, follows every redirect through the auth server
// and the fakes, and returns "connected" or "not_connected" from the page the
// auth server ends on.
func (f *connectFixture) followConnectLink(t *testing.T, link, browserSubject string) string {
	t.Helper()
	f.identity.QueueUser(&mockoidc.MockUser{Subject: browserSubject, Email: browserSubject + "@idp.example.com"})
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	resp, err := browser.Get(link)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	// The embedder's return URL is not set, so the ending is the fixed page.
	page := string(body)
	switch {
	case strings.Contains(page, "Not connected."):
		return "not_connected"
	case strings.Contains(page, "Connected."):
		return "connected"
	}
	t.Fatalf("the connect ended on an unrecognised page (status %d): %s", resp.StatusCode, page)
	return ""
}
