// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// issuerProvider reports an RFC 9207 issuer, and whether iss is promised, as
// upstream.ResponseIssuerReporter does.
type issuerProvider struct {
	upstream.OAuth2Provider
	issuer   string
	promised bool
}

func (p issuerProvider) AuthorizationResponseIssuer() (string, bool) { return p.issuer, p.promised }

func TestExposedCallbackRoutes(t *testing.T) {
	t.Parallel()

	const base = "https://thv.example.com"
	// oidc promises iss when advertised; oauth2 promises it with issuer set.
	oidc := func(name, redirectURI string, advertises bool) (UpstreamConfig, upstream.OAuth2Provider) {
		return UpstreamConfig{Name: name, Type: UpstreamProviderTypeOIDC,
				OIDCConfig: &upstream.OIDCConfig{CommonOAuthConfig: upstream.CommonOAuthConfig{RedirectURI: redirectURI}}},
			issuerProvider{issuer: "https://" + name + ".example.com", promised: advertises}
	}
	oauth2 := func(name, redirectURI, issuer string) (UpstreamConfig, upstream.OAuth2Provider) {
		return UpstreamConfig{Name: name, Type: UpstreamProviderTypeOAuth2,
				OAuth2Config: &upstream.OAuth2Config{
					CommonOAuthConfig: upstream.CommonOAuthConfig{RedirectURI: redirectURI}, Issuer: issuer,
				}},
			issuerProvider{issuer: issuer, promised: issuer != ""}
	}
	type entry struct {
		cfg      UpstreamConfig
		provider upstream.OAuth2Provider
	}
	pair := func(cfg UpstreamConfig, p upstream.OAuth2Provider) entry { return entry{cfg, p} }

	tests := []struct {
		name      string
		upstreams []entry
		want      []callbackRouteExposure
	}{
		{
			name:      "a single upstream is never listed",
			upstreams: []entry{pair(oauth2("github", base+"/oauth/callback", ""))},
		},
		{
			name: "upstreams that promise iss may share a route",
			upstreams: []entry{
				pair(oidc("corp", base+"/oauth/callback", true)),
				pair(oauth2("drive", base+"/oauth/callback", "https://accounts.google.com")),
			},
		},
		{
			name: "upstreams on their own routes are not listed",
			upstreams: []entry{
				pair(oidc("corp", base+"/oauth/callback", false)),
				pair(oauth2("github", base+"/oauth/callback/github", "")),
			},
		},
		{
			name: "upstreams on a shared route that do not promise iss are listed",
			upstreams: []entry{
				pair(oidc("corp", base+"/oauth/callback?tenant=a", true)),
				pair(oidc("jira", base+"/oauth/callback", false)),
				pair(oauth2("github", base+"/prefix/oauth/callback", "")),
			},
			want: []callbackRouteExposure{
				{upstream: "jira", route: "/oauth/callback", sharedWith: []string{"corp", "github"},
					redirectURI: base + "/oauth/callback/jira"},
				{upstream: "github", route: "/oauth/callback", sharedWith: []string{"corp", "jira"},
					redirectURI: base + "/prefix/oauth/callback/github", canSetIssuer: true},
			},
		},
		{
			name: "an OAuth2 upstream without issuer with another route under its own is listed",
			upstreams: []entry{
				pair(oauth2("github", base+"/oauth/callback", "")),
				pair(oidc("saas", base+"/oauth/callback/saas", true)),
			},
			want: []callbackRouteExposure{
				{upstream: "github", route: "/oauth/callback", routesBelow: []string{"saas"},
					redirectURI: base + "/oauth/callback/github", canSetIssuer: true},
			},
		},
		{
			name: "a redirect URI that names no callback route suggests the route on its origin",
			upstreams: []entry{
				pair(oidc("corp", "https://gw.example.com/custom/cb", false)),
				pair(oidc("jira", base+"/oauth/callback", true)),
			},
			want: []callbackRouteExposure{
				{upstream: "corp", route: "/oauth/callback", sharedWith: []string{"jira"},
					redirectURI: "https://gw.example.com/oauth/callback/corp"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfgs := make([]UpstreamConfig, 0, len(tt.upstreams))
			built := make([]handlers.NamedUpstream, 0, len(tt.upstreams))
			for _, e := range tt.upstreams {
				cfgs = append(cfgs, e.cfg)
				built = append(built, handlers.NamedUpstream{
					Name: e.cfg.Name, Provider: e.provider, CallbackRoute: handlers.CallbackRoute(e.cfg.redirectURI()),
				})
			}
			assert.Equal(t, tt.want, exposedCallbackRoutes(cfgs, built))
		})
	}
}
