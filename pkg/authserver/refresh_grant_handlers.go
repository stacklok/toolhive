// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"slices"

	"authelia.com/provider/oauth2"

	oauthserver "github.com/stacklok/toolhive/pkg/authserver/server"
)

// refreshGrantValidators runs the refresh-grant validators as validators of
// the refresh_token grant: the built-in upstream refresh guard, when enabled,
// followed by the embedder-supplied token endpoint handlers
// (Config.RefreshGrantHandlers).
//
// All handlers live in one registered value because the OAuth2 provider's
// TokenEndpointHandlers.Append drops a handler whose concrete type is already
// registered: wrapping each handler separately would register only the first.
//
// Only the handlers' request phase (HandleTokenEndpointRequest) runs. The
// response phase is never delegated: by then the built-in refresh handler has
// already rotated the refresh token, so a handler error there would leave the
// client with no tokens and a dead refresh token, and a handler could rewrite
// the issued response. The type implements only oauth2.TokenEndpointHandler,
// so the handlers are never registered for revocation, introspection or the
// authorize endpoint.
type refreshGrantValidators struct {
	handlers []oauth2.TokenEndpointHandler
}

var _ oauth2.TokenEndpointHandler = (*refreshGrantValidators)(nil)

// CanSkipClientAuth always returns false: an embedder's handler validates a
// grant the built-in refresh handler has already accepted and must never
// relax the client authentication that grant requires.
func (*refreshGrantValidators) CanSkipClientAuth(context.Context, oauth2.AccessRequester) bool {
	return false
}

// CanHandleTokenEndpointRequest reports whether the request is a refresh_token
// grant.
func (*refreshGrantValidators) CanHandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) bool {
	return isRefreshTokenGrant(requester)
}

// GrantTypesSupported returns nil because this handler only augments the refresh_token grant.
func (*refreshGrantValidators) GrantTypesSupported(context.Context) []string { return nil }

// CodeChallengeMethodsSupported returns nil because this handler does not enforce PKCE.
func (*refreshGrantValidators) CodeChallengeMethodsSupported(context.Context) []string { return nil }

// IDTokenSigningAlgValuesSupported returns nil because this handler does not issue ID tokens.
func (*refreshGrantValidators) IDTokenSigningAlgValuesSupported(context.Context) []string { return nil }

// RFC8693TokenTypesSupported returns nil because this handler does not issue RFC 8693 tokens.
func (*refreshGrantValidators) RFC8693TokenTypesSupported(context.Context) []string { return nil }

// HandleTokenEndpointRequest runs each handler that accepts the request, in
// order, and returns the first refusal. It runs after the built-in refresh
// handler has authenticated the client and loaded the refresh session, and
// before any handler populates the response, so a refusal issues no tokens
// and leaves the refresh token unrotated. A handler returning
// oauth2.ErrUnknownRequest is treated as having nothing to say, matching how
// the provider itself treats that error.
func (v *refreshGrantValidators) HandleTokenEndpointRequest(ctx context.Context, requester oauth2.AccessRequester) error {
	if !v.CanHandleTokenEndpointRequest(ctx, requester) {
		return oauth2.ErrUnknownRequest
	}
	for _, h := range v.handlers {
		if !h.CanHandleTokenEndpointRequest(ctx, requester) {
			continue
		}
		if err := h.HandleTokenEndpointRequest(ctx, requester); err != nil && !errors.Is(err, oauth2.ErrUnknownRequest) {
			return err
		}
	}
	return nil
}

// PopulateTokenEndpointResponse never delegates to the handlers, so the seam
// can only refuse a grant, never alter or break an issued response. The provider
// calls it on every registered handler; ErrUnknownRequest tells it this
// handler contributes nothing.
func (*refreshGrantValidators) PopulateTokenEndpointResponse(
	context.Context, oauth2.AccessRequester, oauth2.AccessResponder,
) error {
	return oauth2.ErrUnknownRequest
}

// isRefreshTokenGrant reports whether the request's sole grant type is
// refresh_token, matching the check the built-in refresh handler makes.
func isRefreshTokenGrant(requester oauth2.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(string(oauth2.GrantTypeRefreshToken))
}

// refreshGrantHandlerFactories returns the factory that registers the
// refresh-grant validators (see refreshGrantValidatorChain) with
// createProvider, or none when there are no validators.
func refreshGrantHandlerFactories(handlers []oauth2.TokenEndpointHandler) []oauthserver.Factory {
	if len(handlers) == 0 {
		return nil
	}
	validators := &refreshGrantValidators{handlers: slices.Clone(handlers)}
	return []oauthserver.Factory{
		func(*oauthserver.AuthorizationServerConfig, oauth2.Storage, any) (any, error) {
			return validators, nil
		},
	}
}
