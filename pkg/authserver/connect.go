// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"errors"
	"net/url"

	"github.com/stacklok/toolhive/pkg/authserver/server/handlers"
)

// ErrConnectUnavailable is returned by ConnectURL when the auth server cannot
// connect the provider: the connect entry point or user-keyed upstream storage
// is off, the provider is not configured, or it is the identity provider (the
// first upstream).
var ErrConnectUnavailable = errors.New("connect unavailable")

// connectLinker is the capability ConnectURL detects. It is deliberately not
// part of Server, so an external Server implementation keeps compiling.
type connectLinker interface {
	connectURL(provider string) (string, error)
}

// ConnectURL returns the fixed link that connects provider for whoever opens it
// and signs in at the identity provider. The link is the same for every user and
// carries only the provider name. The base is AuthorizationEndpointBaseURL, else
// the issuer, never a request header. It returns ErrConnectUnavailable when s
// does not implement the capability or cannot connect provider.
//
// # Stability
//
// This API is experimental. It is ready to use, but it may change in a minor
// release while ToolHive gains its first embedders. ToolHive lists each change in
// the release notes. Binding the link to the requesting user may add a new
// function next to this one.
func ConnectURL(s Server, provider string) (string, error) {
	linker, ok := s.(connectLinker)
	if !ok {
		return "", ErrConnectUnavailable
	}
	return linker.connectURL(provider)
}

func (s *server) connectURL(provider string) (string, error) {
	if !s.oauthHandler.Connectable(provider) {
		return "", ErrConnectUnavailable
	}
	u, err := url.Parse(s.connectBaseURL)
	if err != nil {
		return "", ErrConnectUnavailable
	}
	u = u.JoinPath(handlers.ConnectPath)
	u.RawQuery = url.Values{"provider": {provider}}.Encode()
	return u.String(), nil
}
