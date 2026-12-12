// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// unsafeJWSGuardClientAuthenticationStrategy refuses client assertions that
// oauth2jose.IsUnsafeJWS flags before next parses them. Every value of a
// repeated client_assertion is checked, since the provider reads the first and
// a later strategy might read another.
type unsafeJWSGuardClientAuthenticationStrategy struct {
	next oauth2.ClientAuthenticationStrategy
}

func newUnsafeJWSGuardClientAuthenticationStrategy(
	next oauth2.ClientAuthenticationStrategy,
) oauth2.ClientAuthenticationStrategy {
	return &unsafeJWSGuardClientAuthenticationStrategy{next: next}
}

func (s *unsafeJWSGuardClientAuthenticationStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *unsafeJWSGuardClientAuthenticationStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	for _, assertion := range form["client_assertion"] {
		if oauth2jose.IsUnsafeJWS(assertion) {
			slog.Warn("rejected client assertion that is not a compact JWS with a short JSON header, a JSON payload and no embedded key")
			return nil, "", oauth2.ErrInvalidClient.WithHintf(
				"The client_assertion must be a compact JWS with a JSON header and payload, a protected header of at most %d "+
					"characters, and no embedded JSON Web Key.", oauthproto.MaxJWSHeaderLength)
		}
	}
	return s.next.AuthenticateClient(ctx, r, form, strategy)
}
