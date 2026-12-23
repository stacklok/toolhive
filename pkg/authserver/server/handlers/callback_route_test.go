// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

func TestCallbackRoute(t *testing.T) {
	t.Parallel()

	tests := []struct {
		redirectURI string
		want        string
	}{
		{"https://thv.example.com/oauth/callback", "/oauth/callback"},
		{"https://thv.example.com/oauth/callback/saas", "/oauth/callback/saas"},
		{"https://thv.example.com/prefix/oauth/callback/saas", "/oauth/callback/saas"},
		{"https://thv.example.com/prefix/oauth/callback", "/oauth/callback"},
		{"https://thv.example.com/oauth/callback/saas/", "/oauth/callback"},
		{"https://thv.example.com/oauth/callback/a/b", "/oauth/callback"},
		{"https://thv.example.com/fooauth/callback/saas", "/oauth/callback"},
		{"https://thv.example.com/custom/cb", "/oauth/callback"},
		{"", "/oauth/callback"},
		{"/oauth/callback/saas", "/oauth/callback/saas"},
		{"https://thv.example.com/oauth/callback/corp%2Fsaas", "/oauth/callback/corp%2Fsaas"},
		{"https://thv.example.com/oauth/callback/corp|%2Foauth%2Fcallback", "/oauth/callback/corp|%2Foauth%2Fcallback"},
		{"https://thv.example.com/oauth/callback/my%20saas", "/oauth/callback/my%20saas"},
		{"://bad", "/oauth/callback"},
	}
	for _, tt := range tests {
		t.Run(tt.redirectURI, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, CallbackRoute(tt.redirectURI))
		})
	}
}

func TestCallbackRouteOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path      string
		wantRoute string
		wantOK    bool
	}{
		{"/oauth/callback", "/oauth/callback", true},
		{"/oauth/callback/saas", "/oauth/callback/saas", true},
		{"/auth/oauth/callback/saas", "/oauth/callback/saas", true},
		{"/auth/oauth/callback", "/oauth/callback", true},
		{"/oauth/callback/", "", false},
		{"/oauth/callback/saas/", "", false},
		{"/oauth/callback/saas/extra", "", false},
		{"/oauth/callbackx", "", false},
		{"/oauth/callback/corp%2Foauth%2Fcallback%2Fsaas", "/oauth/callback/corp%2Foauth%2Fcallback%2Fsaas", true},
		{"/oauth/token", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			route, ok := callbackRouteOf(tt.path)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantRoute, route)
		})
	}
}

func TestCallbackRouteWithTrailingSlash(t *testing.T) {
	t.Parallel()

	tests := []struct {
		redirectURI string
		want        bool
	}{
		{"https://thv.example.com/oauth/callback/", false},
		{"https://thv.example.com/oauth/callback/jira/", true},
		{"https://thv.example.com/oauth/callback/jira/?tenant=a", true},
		{"https://thv.example.com/prefix/oauth/callback/jira/", true},
		{"https://thv.example.com/oauth/callback", false},
		{"https://thv.example.com/oauth/callback/jira", false},
		{"https://thv.example.com/custom/cb/", false},
		{"https://thv.example.com/", false},
		{"://bad", false},
	}
	for _, tt := range tests {
		t.Run(tt.redirectURI, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, CallbackRouteWithTrailingSlash(tt.redirectURI))
		})
	}
}

// TestCallbackHandler_CallbackRouteIdentifiesUpstream pins the route check
// in a two-upstream chain (RFC 9700 section 4.4). The pending leg was sent to
// the second upstream ("saas"), and a response arrives on the first upstream's
// ("corp") route, on a route no upstream owns, or on a path whose encoded
// slashes end in saas's route. The callback must refuse each without sending
// the code to any token endpoint and without consuming the pending record, and
// accept a response only on the route of the upstream the leg was sent to.
func TestCallbackHandler_CallbackRouteIdentifiesUpstream(t *testing.T) {
	t.Parallel()

	const (
		saasRoute = "/oauth/callback/saas"
		state     = "saas-leg-state"
	)

	tests := []struct {
		name string
		// saasRoute and corpRoute are the upstreams' CallbackRoutes; an empty
		// corpRoute keeps the default.
		saasRoute string
		corpRoute string
		// viaMux serves the handler behind an http.ServeMux on "/oauth/", as
		// EmbeddedAuthServer.Routes mounts it.
		viaMux bool
		// connect seeds a connect record for corp instead of saas's chain leg.
		connect  bool
		path     string
		query    string
		wantCode int
	}{
		{
			name:      "code on first upstream's route is refused",
			saasRoute: saasRoute, path: "/oauth/callback", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "upstream error on first upstream's route is refused",
			saasRoute: saasRoute, path: "/oauth/callback", query: "error=access_denied",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "code on a route no upstream owns is refused",
			saasRoute: saasRoute, path: "/oauth/callback/other", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "connect record for corp on saas's route is refused",
			saasRoute: saasRoute, connect: true, path: saasRoute, query: "code=saas-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "code on the pending upstream's own route completes the leg",
			saasRoute: saasRoute, path: saasRoute, query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
		// The router treats an encoded slash as part of the {upstream}
		// segment, so the route must too: these paths name a route no
		// upstream owns, not saas's.
		{
			name:      "encoded slashes ending in the pending upstream's route are refused",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp",
			path: "/oauth/callback/corp%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "encoded dot segments ending in the pending upstream's route are refused",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp",
			path: "/oauth/callback/corp%2F..%2F..%2F..%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "encoded slashes are refused behind a ServeMux",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: "/oauth/callback/corp%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "encoded dot segments are refused behind a ServeMux",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: "/oauth/callback/corp%2F..%2F..%2F..%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "code on the pending upstream's own route completes the leg behind a ServeMux",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: saasRoute, query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
		// A byte such as | or ^ in the path makes url.URL.EscapedPath drop
		// RawPath and re-escape the decoded path, turning each %2F back into
		// a slash, while the router still matches {upstream} on RawPath.
		{
			name:      "pipe before encoded slashes ending in the pending upstream's route is refused",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp",
			path: "/oauth/callback/corp|%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "pipe before encoded slashes is refused behind a ServeMux",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: "/oauth/callback/corp|%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "caret before encoded slashes ending in the pending upstream's route is refused",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp",
			path: "/oauth/callback/corp^%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "caret before encoded slashes is refused behind a ServeMux",
			saasRoute: saasRoute, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: "/oauth/callback/corp^%2Foauth%2Fcallback%2Fsaas", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "pipe before encoded slashes ending in the default route is refused",
			saasRoute: CallbackPath, corpRoute: "/oauth/callback/corp",
			path: "/oauth/callback/corp|%2Foauth%2Fcallback", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		{
			name:      "pipe before encoded slashes ending in the default route is refused behind a ServeMux",
			saasRoute: CallbackPath, corpRoute: "/oauth/callback/corp", viaMux: true,
			path: "/oauth/callback/corp|%2Foauth%2Fcallback", query: "code=corp-code",
			wantCode: http.StatusBadRequest,
		},
		// An encoded route must keep matching as configured: reading the
		// decoded path instead would turn my%20saas into "my saas".
		{
			name:      "code on the pending upstream's encoded route completes the leg",
			saasRoute: "/oauth/callback/my%20saas",
			path:      "/oauth/callback/my%20saas", query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
		{
			name:      "code on the pending upstream's encoded route completes the leg behind a ServeMux",
			saasRoute: "/oauth/callback/my%20saas", viaMux: true,
			path: "/oauth/callback/my%20saas", query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, cfg, stor, storState := baseTestSetup(t)
			corp, saas := multiUpstreamIdentities()
			handler, err := NewHandler(provider, cfg, stor, []NamedUpstream{
				{Name: "corp", Provider: corp, CallbackRoute: tt.corpRoute},
				{Name: "saas", Provider: saas, CallbackRoute: tt.saasRoute},
			})
			require.NoError(t, err)

			// The user's corp leg already completed.
			storState.upstreamTokens["user-session:corp"] = &storage.UpstreamTokens{
				ProviderID:  "corp",
				AccessToken: "corp-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
				ClientID:    testAuthClientID,
				UserID:      "test-user",
			}
			pending := &storage.PendingAuthorization{
				ClientID:             testAuthClientID,
				RedirectURI:          testAuthRedirectURI,
				State:                "client-state",
				PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				PKCEMethod:           "S256",
				Scopes:               []string{"openid"},
				InternalState:        state,
				UpstreamPKCEVerifier: "saas-leg-pkce-verifier-0123456789012345678901",
				UpstreamProviderName: "saas",
				SessionID:            "user-session",
				ChainUpstreams:       []string{"corp", "saas"},
				ResolvedUserID:       "test-user",
				CreatedAt:            time.Now(),
			}
			if tt.connect {
				pending.ClientID, pending.RedirectURI, pending.ChainUpstreams, pending.ResolvedUserID = "", "", nil, ""
				pending.UpstreamProviderName = "corp"
				pending.Connect = &storage.ConnectTarget{Provider: "saas"}
			}
			cookie := bindPending(t, storState, state, pending)
			if tt.connect {
				pending.ConsentStage = ""
			}

			req := httptest.NewRequest(http.MethodGet, tt.path+"?"+tt.query+"&state="+state, nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			var routes = handler.Routes()
			if tt.viaMux {
				mux := http.NewServeMux()
				mux.Handle("/oauth/", routes)
				routes = mux
			}
			routes.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			_, pendingLeft := storState.pendingAuths[state]
			if tt.wantCode == http.StatusBadRequest {
				assert.Contains(t, rec.Body.String(), "wrong callback route")
				assert.Empty(t, saas.capturedCode, "code must not reach saas's token endpoint")
				assert.Empty(t, corp.capturedCode, "code must not reach corp's token endpoint")
				assert.True(t, pendingLeft, "refused response must not consume the pending record")
				return
			}
			assert.Equal(t, "saas-code", saas.capturedCode)
			assert.Empty(t, corp.capturedCode)
			assert.False(t, pendingLeft, "completed leg consumes the pending record")
		})
	}
}

// TestCallbackHandler_SingleUpstreamSkipsRouteCheck pins that a single
// upstream behaves as before per-upstream routes existed. Its redirect_uri
// .../oauth/callback/mcp, which an ingress rewrites to /oauth/callback, gives
// it the route /oauth/callback/mcp, yet the callback on /oauth/callback
// completes: with one upstream there is nothing to mix up.
func TestCallbackHandler_SingleUpstreamSkipsRouteCheck(t *testing.T) {
	t.Parallel()
	provider, cfg, stor, storState := baseTestSetup(t)
	mockUpstream := &mockIDPProvider{
		providerType: upstream.ProviderTypeOAuth2,
		exchangeResult: &upstream.Identity{
			Tokens:  &upstream.Tokens{AccessToken: "access", ExpiresAt: time.Now().Add(time.Hour)},
			Subject: "user-1",
		},
	}
	handler, err := NewHandler(provider, cfg, stor, []NamedUpstream{{
		Name: "test-upstream", Provider: mockUpstream,
		CallbackRoute: CallbackRoute("https://gw.example.com/oauth/callback/mcp"),
	}})
	require.NoError(t, err)
	pending := &storage.PendingAuthorization{
		ClientID:             testAuthClientID,
		RedirectURI:          testAuthRedirectURI,
		State:                "client-state",
		PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		PKCEMethod:           "S256",
		InternalState:        testInternalState,
		UpstreamPKCEVerifier: "test-upstream-pkce-verifier-12345678901234567890",
		SessionID:            "session-single",
		UpstreamProviderName: "test-upstream",
		CreatedAt:            time.Now(),
	}
	cookie := bindPending(t, storState, testInternalState, pending)

	req := httptest.NewRequest(http.MethodGet,
		"/oauth/callback?code=upstream-code&state="+testInternalState, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.Routes().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("Location"), "code=")
	assert.Equal(t, "upstream-code", mockUpstream.capturedCode)
	assert.NotContains(t, storState.pendingAuths, testInternalState)
}

// issuerReportingIDP is a mockIDPProvider that reports its RFC 9207 issuer,
// as an OIDC upstream does from its discovery document.
type issuerReportingIDP struct {
	*mockIDPProvider
	issuer   string
	required bool
}

var _ upstream.ResponseIssuerReporter = (*issuerReportingIDP)(nil)

func (p *issuerReportingIDP) AuthorizationResponseIssuer() (string, bool) {
	return p.issuer, p.required
}

// TestCallbackHandler_IssuerIdentifiesUpstream covers what the callback route
// cannot tell: corp accepts a wildcard redirect_uri, so its response can arrive
// on saas's route under the state of a saas leg, but its RFC 9207 iss names
// corp. The callback must refuse it before any code reaches a token endpoint
// and leave the pending record in place, while responses whose iss names saas,
// or that carry no iss where none is promised, still complete.
func TestCallbackHandler_IssuerIdentifiesUpstream(t *testing.T) {
	t.Parallel()

	const (
		corpIssuer = "https://corp.example.com"
		saasIssuer = "https://saas.example.com"
		saasRoute  = "/oauth/callback/saas"
		state      = "saas-leg-state"
	)

	tests := []struct {
		name string
		// saasReports makes saas report saasIssuer; saasRequired makes it
		// advertise authorization_response_iss_parameter_supported. corp
		// always reports corpIssuer and advertises it.
		saasReports  bool
		saasRequired bool
		query        string
		wantCode     int
		// wantBody is the refusal text; empty means the iss-mismatch text.
		wantBody string
	}{
		{
			name:        "iss of another upstream on an upstream that reports its issuer is refused",
			saasReports: true, query: "code=corp-code&iss=" + url.QueryEscape(corpIssuer),
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "iss of another upstream on an upstream that reports no issuer is refused",
			query:    "code=corp-code&iss=" + url.QueryEscape(corpIssuer),
			wantCode: http.StatusBadRequest,
		},
		{
			name:        "upstream error carrying another upstream's iss is refused",
			saasReports: true, query: "error=access_denied&iss=" + url.QueryEscape(corpIssuer),
			wantCode: http.StatusBadRequest,
		},
		{
			name:        "missing iss from an upstream that advertises it is refused",
			saasReports: true, saasRequired: true, query: "code=saas-code",
			wantCode: http.StatusBadRequest, wantBody: "missing the iss parameter",
		},
		{
			name:        "upstream error without iss from an upstream that advertises it reaches the normal error handling",
			saasReports: true, saasRequired: true, query: "error=access_denied",
			wantCode: http.StatusSeeOther,
		},
		{
			name:        "an iss that is not the pending upstream's issuer and no upstream reports is refused",
			saasReports: true, query: "code=saas-code&iss=" + url.QueryEscape("https://elsewhere.example.com"),
			wantCode: http.StatusBadRequest,
		},
		{
			name:        "repeated iss is refused",
			saasReports: true,
			query:       "code=saas-code&iss=" + url.QueryEscape(saasIssuer) + "&iss=" + url.QueryEscape(saasIssuer),
			wantCode:    http.StatusBadRequest,
		},
		{
			name:        "the pending upstream's iss completes the leg",
			saasReports: true, saasRequired: true, query: "code=saas-code&iss=" + url.QueryEscape(saasIssuer),
			wantCode: http.StatusSeeOther,
		},
		{
			name:        "the pending upstream's iss completes the leg when it does not advertise iss",
			saasReports: true, query: "code=saas-code&iss=" + url.QueryEscape(saasIssuer),
			wantCode: http.StatusSeeOther,
		},
		{
			name:        "no iss from an upstream that does not advertise it completes the leg",
			saasReports: true, query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
		{
			name:     "an iss no upstream reports, on an upstream that reports no issuer, completes the leg",
			query:    "code=saas-code&iss=" + url.QueryEscape("https://elsewhere.example.com"),
			wantCode: http.StatusSeeOther,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, cfg, stor, storState := baseTestSetup(t)
			corpMock, saasMock := multiUpstreamIdentities()
			corp := &issuerReportingIDP{mockIDPProvider: corpMock, issuer: corpIssuer, required: true}
			var saas upstream.OAuth2Provider = saasMock
			if tt.saasReports {
				saas = &issuerReportingIDP{mockIDPProvider: saasMock, issuer: saasIssuer, required: tt.saasRequired}
			}
			handler, err := NewHandler(provider, cfg, stor, []NamedUpstream{
				{Name: "corp", Provider: corp},
				{Name: "saas", Provider: saas, CallbackRoute: saasRoute},
			})
			require.NoError(t, err)

			storState.upstreamTokens["user-session:corp"] = &storage.UpstreamTokens{
				ProviderID:  "corp",
				AccessToken: "corp-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
				ClientID:    testAuthClientID,
				UserID:      "test-user",
			}
			cookie := bindPending(t, storState, state, &storage.PendingAuthorization{
				ClientID:             testAuthClientID,
				RedirectURI:          testAuthRedirectURI,
				State:                "client-state",
				PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				PKCEMethod:           "S256",
				Scopes:               []string{"openid"},
				InternalState:        state,
				UpstreamPKCEVerifier: "saas-leg-pkce-verifier-0123456789012345678901",
				UpstreamProviderName: "saas",
				SessionID:            "user-session",
				ChainUpstreams:       []string{"corp", "saas"},
				ResolvedUserID:       "test-user",
				CreatedAt:            time.Now(),
			})

			req := httptest.NewRequest(http.MethodGet, saasRoute+"?"+tt.query+"&state="+state, nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			handler.Routes().ServeHTTP(rec, req)

			assert.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			_, pendingLeft := storState.pendingAuths[state]
			if tt.wantCode == http.StatusBadRequest {
				wantBody := tt.wantBody
				if wantBody == "" {
					wantBody = "different identity provider"
				}
				assert.Contains(t, rec.Body.String(), wantBody)
				assert.Empty(t, saasMock.capturedCode, "code must not reach saas's token endpoint")
				assert.Empty(t, corpMock.capturedCode, "code must not reach corp's token endpoint")
				assert.True(t, pendingLeft, "refused response must not consume the pending record")
				return
			}
			assert.Empty(t, corpMock.capturedCode)
			assert.False(t, pendingLeft, "the leg ends and consumes the pending record")
			if strings.Contains(tt.query, "error=") {
				assert.Empty(t, saasMock.capturedCode, "an error response must not reach saas's token endpoint")
				assert.Contains(t, rec.Header().Get("Location"), "error=")
				return
			}
			assert.Equal(t, "saas-code", saasMock.capturedCode)
		})
	}
}

// TestCallbackHandler_IssuerSeparatesUpstreamsOnRelatedRoutes covers the
// layouts where the route alone cannot tell which upstream answered, and iss
// must. On a route corp and saas share, a code with the other upstream's iss
// is refused, and one without iss passes when the pending upstream does not
// promise iss; an upstream error without iss still reaches the client as an
// error. When saas's route sits under corp's (corp on
// /oauth/callback, saas on /oauth/callback/saas), an IdP that accepts any
// redirect_uri below the registered one, as GitHub does, can be made to answer
// on saas's route; corp's iss gives it away. Two upstreams with one issuer
// (two clients at one authorization server) are not told apart.
func TestCallbackHandler_IssuerSeparatesUpstreamsOnRelatedRoutes(t *testing.T) {
	t.Parallel()

	const (
		corpIssuer   = "https://corp.example.com"
		saasIssuer   = "https://saas.example.com"
		googleIssuer = "https://accounts.google.com"
		saasRoute    = "/oauth/callback/saas"
		state        = "saas-leg-state"
	)
	iss := func(issuer string) string { return "&iss=" + url.QueryEscape(issuer) }

	tests := []struct {
		name string
		// corpIssuer and saasIssuer are the issuers each upstream reports
		// (without advertising iss); empty reports none, as plain OAuth 2.0.
		corpIssuer, saasIssuer string
		// saasRoute is saas's CallbackRoute; empty shares corp's.
		saasRoute string
		path      string
		query     string
		wantCode  int
	}{
		{
			name:       "shared route: code with the other upstream's iss is refused",
			corpIssuer: corpIssuer, saasIssuer: saasIssuer,
			path: CallbackPath, query: "code=corp-code" + iss(corpIssuer),
			wantCode: http.StatusBadRequest,
		},
		{
			// Neither promises iss, so nothing tells them apart; the auth
			// server warns about this layout at startup.
			name:       "shared route: code without iss from an upstream that does not promise it completes the leg",
			corpIssuer: corpIssuer, saasIssuer: saasIssuer,
			path: CallbackPath, query: "code=saas-code",
			wantCode: http.StatusSeeOther,
		},
		{
			name:       "shared route: code with the pending upstream's iss completes the leg",
			corpIssuer: corpIssuer, saasIssuer: saasIssuer,
			path: CallbackPath, query: "code=saas-code" + iss(saasIssuer),
			wantCode: http.StatusSeeOther,
		},
		{
			name:       "shared route: upstream error without iss reaches the normal error handling",
			corpIssuer: corpIssuer, saasIssuer: saasIssuer,
			path: CallbackPath, query: "error=access_denied",
			wantCode: http.StatusSeeOther,
		},
		{
			name:       "route under another upstream's: that upstream's code with its iss is refused",
			corpIssuer: corpIssuer, saasRoute: saasRoute,
			path: saasRoute, query: "code=corp-code" + iss(corpIssuer),
			wantCode: http.StatusBadRequest,
		},
		{
			name:       "same issuer: code with the issuer both upstreams report completes the leg",
			corpIssuer: googleIssuer, saasIssuer: googleIssuer, saasRoute: saasRoute,
			path: saasRoute, query: "code=saas-code" + iss(googleIssuer),
			wantCode: http.StatusSeeOther,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, cfg, stor, storState := baseTestSetup(t)
			corpMock, saasMock := multiUpstreamIdentities()
			reporting := func(m *mockIDPProvider, issuer string) upstream.OAuth2Provider {
				if issuer == "" {
					return m
				}
				return &issuerReportingIDP{mockIDPProvider: m, issuer: issuer}
			}
			handler, err := NewHandler(provider, cfg, stor, []NamedUpstream{
				{Name: "corp", Provider: reporting(corpMock, tt.corpIssuer)},
				{Name: "saas", Provider: reporting(saasMock, tt.saasIssuer), CallbackRoute: tt.saasRoute},
			})
			require.NoError(t, err)

			storState.upstreamTokens["user-session:corp"] = &storage.UpstreamTokens{
				ProviderID:  "corp",
				AccessToken: "corp-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
				ClientID:    testAuthClientID,
				UserID:      "test-user",
			}
			cookie := bindPending(t, storState, state, &storage.PendingAuthorization{
				ClientID:             testAuthClientID,
				RedirectURI:          testAuthRedirectURI,
				State:                "client-state",
				PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				PKCEMethod:           "S256",
				Scopes:               []string{"openid"},
				InternalState:        state,
				UpstreamPKCEVerifier: "saas-leg-pkce-verifier-0123456789012345678901",
				UpstreamProviderName: "saas",
				SessionID:            "user-session",
				ChainUpstreams:       []string{"corp", "saas"},
				ResolvedUserID:       "test-user",
				CreatedAt:            time.Now(),
			})

			req := httptest.NewRequest(http.MethodGet, tt.path+"?"+tt.query+"&state="+state, nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			handler.Routes().ServeHTTP(rec, req)

			assert.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			assert.Empty(t, corpMock.capturedCode, "code must not reach corp's token endpoint")
			_, pendingLeft := storState.pendingAuths[state]
			if tt.wantCode == http.StatusBadRequest {
				assert.Contains(t, rec.Body.String(), "different identity provider")
				assert.Empty(t, saasMock.capturedCode, "code must not reach saas's token endpoint")
				assert.True(t, pendingLeft, "refused response must not consume the pending record")
				return
			}
			assert.False(t, pendingLeft, "the leg ends and consumes the pending record")
			if strings.Contains(tt.query, "error=") {
				assert.Empty(t, saasMock.capturedCode)
				assert.Contains(t, rec.Header().Get("Location"), "error=access_denied")
				return
			}
			assert.Equal(t, "saas-code", saasMock.capturedCode)
		})
	}
}

// tokenEndpointReportingIDP is an issuerReportingIDP that also reports the
// token endpoint it redeems codes at, as upstream.BaseOAuth2Provider does.
type tokenEndpointReportingIDP struct {
	*issuerReportingIDP
	tokenEndpoint string
}

var _ upstream.TokenEndpointReporter = (*tokenEndpointReportingIDP)(nil)

func (p *tokenEndpointReportingIDP) TokenEndpointURL() string { return p.tokenEndpoint }

// TestCallbackHandler_SharedTokenEndpointAcceptsOtherUpstreamIssuer covers an
// OIDC upstream and an OAuth 2.0 upstream without issuer at one authorization
// server (Google sign-in plus Google Drive) on the shared default route. The
// OAuth 2.0 leg's response carries the OIDC upstream's iss. It is accepted
// only when both upstreams report the same token endpoint, so the code goes
// back to the server that issued it; another token endpoint, or a provider
// that does not report one, is still refused.
func TestCallbackHandler_SharedTokenEndpointAcceptsOtherUpstreamIssuer(t *testing.T) {
	t.Parallel()

	const (
		googleIssuer = "https://accounts.google.com"
		googleToken  = "https://oauth2.googleapis.com/token"
		realmA       = "https://kc.example.com/realms/a"
		realmB       = "https://kc.example.com/realms/b"
		tokenPath    = "/protocol/openid-connect/token"
		state        = "saas-leg-state"
	)

	tests := []struct {
		name string
		// corpIssuer and corpToken are what the OIDC upstream corp reports;
		// it always promises iss.
		corpIssuer, corpToken string
		// saasToken is the token endpoint the OAuth 2.0 upstream saas, which
		// has no issuer, reports; saasNoReporter makes it report none.
		saasToken      string
		saasNoReporter bool
		iss            string
		wantCode       int
	}{
		{
			name:       "same token endpoint: the other upstream's iss completes the leg",
			corpIssuer: googleIssuer, corpToken: googleToken, saasToken: googleToken,
			iss: googleIssuer, wantCode: http.StatusSeeOther,
		},
		{
			name:       "different token endpoint: the other upstream's iss is refused",
			corpIssuer: googleIssuer, corpToken: googleToken, saasToken: "https://saas.example.com/token",
			iss: googleIssuer, wantCode: http.StatusBadRequest,
		},
		{
			name:       "a pending upstream that reports no token endpoint is refused",
			corpIssuer: googleIssuer, corpToken: googleToken, saasNoReporter: true,
			iss: googleIssuer, wantCode: http.StatusBadRequest,
		},
		{
			name:       "two realms on one host with different issuers are refused",
			corpIssuer: realmA, corpToken: realmA + tokenPath, saasToken: realmB + tokenPath,
			iss: realmA, wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, cfg, stor, storState := baseTestSetup(t)
			corpMock, saasMock := multiUpstreamIdentities()
			corp := &tokenEndpointReportingIDP{
				issuerReportingIDP: &issuerReportingIDP{mockIDPProvider: corpMock, issuer: tt.corpIssuer, required: true},
				tokenEndpoint:      tt.corpToken,
			}
			var saas upstream.OAuth2Provider = &tokenEndpointReportingIDP{
				issuerReportingIDP: &issuerReportingIDP{mockIDPProvider: saasMock},
				tokenEndpoint:      tt.saasToken,
			}
			if tt.saasNoReporter {
				saas = &issuerReportingIDP{mockIDPProvider: saasMock}
			}
			handler, err := NewHandler(provider, cfg, stor, []NamedUpstream{
				{Name: "corp", Provider: corp},
				{Name: "saas", Provider: saas},
			})
			require.NoError(t, err)

			storState.upstreamTokens["user-session:corp"] = &storage.UpstreamTokens{
				ProviderID:  "corp",
				AccessToken: "corp-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
				ClientID:    testAuthClientID,
				UserID:      "test-user",
			}
			cookie := bindPending(t, storState, state, &storage.PendingAuthorization{
				ClientID:             testAuthClientID,
				RedirectURI:          testAuthRedirectURI,
				State:                "client-state",
				PKCEChallenge:        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				PKCEMethod:           "S256",
				Scopes:               []string{"openid"},
				InternalState:        state,
				UpstreamPKCEVerifier: "saas-leg-pkce-verifier-0123456789012345678901",
				UpstreamProviderName: "saas",
				SessionID:            "user-session",
				ChainUpstreams:       []string{"corp", "saas"},
				ResolvedUserID:       "test-user",
				CreatedAt:            time.Now(),
			})

			req := httptest.NewRequest(http.MethodGet,
				CallbackPath+"?code=saas-code&iss="+url.QueryEscape(tt.iss)+"&state="+state, nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			handler.Routes().ServeHTTP(rec, req)

			assert.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			assert.Empty(t, corpMock.capturedCode, "code must not reach corp's token endpoint")
			_, pendingLeft := storState.pendingAuths[state]
			if tt.wantCode == http.StatusBadRequest {
				assert.Contains(t, rec.Body.String(), "different identity provider")
				assert.Empty(t, saasMock.capturedCode, "code must not reach saas's token endpoint")
				assert.True(t, pendingLeft, "refused response must not consume the pending record")
				return
			}
			assert.Equal(t, "saas-code", saasMock.capturedCode)
			assert.False(t, pendingLeft, "completed leg consumes the pending record")
		})
	}
}

// multiUpstreamIdentities returns two OAuth2 mocks whose exchanges succeed.
func multiUpstreamIdentities() (*mockIDPProvider, *mockIDPProvider) {
	identity := func(sub string) *upstream.Identity {
		return &upstream.Identity{
			Tokens: &upstream.Tokens{
				AccessToken: sub + "-access-token",
				ExpiresAt:   time.Now().Add(time.Hour),
			},
			Subject: sub,
		}
	}
	return &mockIDPProvider{providerType: upstream.ProviderTypeOAuth2, exchangeResult: identity("corp-user")},
		&mockIDPProvider{providerType: upstream.ProviderTypeOAuth2, exchangeResult: identity("saas-user")}
}
