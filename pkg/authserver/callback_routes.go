// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"

	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// callbackRouteExposure is an upstream whose responses the callback cannot
// tell apart from another upstream's (see exposedCallbackRoutes).
type callbackRouteExposure struct {
	// upstream names the upstream.
	upstream string
	// route is the callback route its redirect URI points at.
	route string
	// sharedWith names the other upstreams on route, when the upstream's
	// provider does not promise iss.
	sharedWith []string
	// routesBelow names the upstreams whose per-upstream routes sit under
	// route (/oauth/callback), when the upstream cannot report an issuer.
	// Only OAuth 2.0 upstreams without issuer are considered: OIDC requires
	// the identity provider to match redirect_uri exactly, so an OIDC
	// upstream cannot be made to answer on a route below its own, and an
	// upstream with issuer is told apart by iss.
	routesBelow []string
	// redirectURI is the URI to register instead: the upstream's own route,
	// on the scheme, host and path prefix of its current redirect URI. Empty
	// when that redirect URI is empty or does not parse.
	redirectURI string
	// canSetIssuer reports an OAuth 2.0 upstream without issuer, which can
	// also be fixed by setting issuer if its provider sends iss.
	canSetIssuer bool
}

// exposedCallbackRoutes returns the upstreams whose responses the callback
// cannot tell apart from another upstream's, with two or more upstreams. cfgs
// and built are the configured and built upstreams, slot for slot (see
// buildUpstreams). An upstream is listed when
//   - another upstream's redirect URI points at its callback route and its
//     provider does not promise iss (upstream.ResponseIssuerReporter): on a
//     shared route only iss tells responses apart, and the callback requires
//     it only from an upstream that promises it; or
//   - it is an OAuth 2.0 upstream without issuer on /oauth/callback, and
//     another upstream's route, /oauth/callback/{name}, sits under it: an
//     identity provider that accepts any redirect URI below the registered
//     one, as GitHub does, can then answer on that route, and nothing in its
//     response names it.
//
// OIDC providers have run discovery by now (upstream.NewOIDCProvider), so
// their promise is known. An optional upstream that has not been constructed
// yet reports no promise and is listed when it shares a route; no leg can
// start through it until it is constructed.
func exposedCallbackRoutes(cfgs []UpstreamConfig, built []handlers.NamedUpstream) []callbackRouteExposure {
	if len(built) < 2 || len(cfgs) != len(built) {
		return nil
	}
	var exposures []callbackRouteExposure
	for i := range built {
		route := built[i].CallbackRoute
		e := callbackRouteExposure{
			upstream:     built[i].Name,
			route:        route,
			canSetIssuer: cfgs[i].OAuth2Config != nil && cfgs[i].OAuth2Config.Issuer == "",
		}
		promised := false
		if reporter, ok := built[i].Provider.(upstream.ResponseIssuerReporter); ok {
			_, promised = reporter.AuthorizationResponseIssuer()
		}
		for j := range built {
			if j == i {
				continue
			}
			if !promised && built[j].CallbackRoute == route {
				e.sharedWith = append(e.sharedWith, built[j].Name)
			}
			if e.canSetIssuer && route == handlers.CallbackPath && built[j].CallbackRoute != handlers.CallbackPath {
				e.routesBelow = append(e.routesBelow, built[j].Name)
			}
		}
		if len(e.sharedWith) == 0 && len(e.routesBelow) == 0 {
			continue
		}
		e.redirectURI = ownCallbackRedirectURI(cfgs[i].redirectURI(), route, built[i].Name)
		exposures = append(exposures, e)
	}
	return exposures
}

// ownCallbackRedirectURI returns redirectURI moved to the per-upstream
// callback route of name: its scheme and host, the path prefix before route
// (when the path ends in route), then /oauth/callback/{name}. The query and
// fragment are dropped. It returns "" for an empty or unparsable redirectURI.
func ownCallbackRedirectURI(redirectURI, route, name string) string {
	if redirectURI == "" {
		return ""
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return ""
	}
	prefix, found := strings.CutSuffix(handlers.RoutingPath(u), route)
	if !found {
		prefix = ""
	}
	return u.Scheme + "://" + u.Host + prefix + handlers.CallbackPath + "/" + url.PathEscape(name)
}

// warnExposedCallbackRoutes logs, once at startup, a WARN for each upstream
// exposedCallbackRoutes lists, with the redirect URI to register instead.
// Such layouts still start, so existing deployments keep signing in after an
// upgrade; a later release will refuse them.
func warnExposedCallbackRoutes(cfgs []UpstreamConfig, built []handlers.NamedUpstream) {
	for _, e := range exposedCallbackRoutes(cfgs, built) {
		// The advice names the configuration that builds the upstream, which
		// may be a program embedding the auth server rather than an operator.
		fix := "the configuration that builds this upstream should give it its own callback route"
		if e.redirectURI != "" {
			fix = fmt.Sprintf("the configuration that builds this upstream should set its redirect URI to %s "+
				"and register that URI at the upstream", e.redirectURI)
		}
		if e.canSetIssuer {
			fix += ", or should set its issuer if the upstream sends iss in every authorization response"
		}
		attrs := []any{"upstream", e.upstream, "callback_route", e.route, "fix", fix}
		if len(e.sharedWith) > 0 {
			attrs = append(attrs, "shares_route_with", slices.Clone(e.sharedWith))
		}
		if len(e.routesBelow) > 0 {
			attrs = append(attrs, "routes_below", slices.Clone(e.routesBelow))
		}
		slog.Warn("the callback cannot tell this upstream's sign-in responses apart from another upstream's; "+
			"a later release will refuse this layout", attrs...)
	}
}
