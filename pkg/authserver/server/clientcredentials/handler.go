// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package clientcredentials provides SPIFFE-bound client credentials handling.
package clientcredentials

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/x/errorsx"

	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Handler restricts the OAuth2 provider's client credentials handler to
// authenticated SPIFFE clients and association policy. It delegates token
// lifetime and issuance to exactly one stock ClientCredentialsGrantHandler.
type Handler struct {
	stock            oauth2.TokenEndpointHandler
	allowedAudiences []string
}

// Factory creates the SPIFFE-aware wrapper around the stock client credentials
// handler. It must only be installed for configured associations that permit
// client_credentials.
func Factory() server.Factory {
	return func(config *server.AuthorizationServerConfig, storage oauth2.Storage, strategy any) (any, error) {
		created := compose.OAuth2ClientCredentialsGrantFactory(config.Config, storage, strategy)
		stock, ok := created.(oauth2.TokenEndpointHandler)
		if !ok {
			return nil, fmt.Errorf("oauth2 client credentials factory returned %T, not a token endpoint handler", created)
		}
		return &Handler{stock: stock, allowedAudiences: config.AllowedAudiences}, nil
	}
}

// CanHandleTokenEndpointRequest handles only the exact client_credentials grant.
func (*Handler) CanHandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(oauthproto.GrantTypeClientCredentials)
}

// CanSkipClientAuth requires authenticated SPIFFE client provenance.
func (*Handler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool { return false }

// GrantTypesSupported returns the grant types supported by this handler.
func (*Handler) GrantTypesSupported(_ context.Context) []string {
	return []string{oauthproto.GrantTypeClientCredentials}
}

// CodeChallengeMethodsSupported returns nil because this handler does not use PKCE.
func (*Handler) CodeChallengeMethodsSupported(_ context.Context) []string { return nil }

// IDTokenSigningAlgValuesSupported returns nil because this handler does not issue ID tokens.
func (*Handler) IDTokenSigningAlgValuesSupported(_ context.Context) []string { return nil }

// RFC8693TokenTypesSupported returns nil because this handler does not issue RFC 8693 tokens.
func (*Handler) RFC8693TokenTypesSupported(_ context.Context) []string { return nil }

// HandleTokenEndpointRequest validates SPIFFE association policy, establishes
// the SPIFFE subject session, and delegates standard client-credentials work to
// the stock handler.
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, requester oauth2.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client, ok := requester.GetClient().(*registration.AuthenticatedSPIFFEClient)
	if !ok {
		clientID := ""
		if requester.GetClient() != nil {
			clientID = requester.GetClient().GetID()
		}
		return reject(clientID, oauth2.ErrUnauthorizedClient, "client is not an authenticated SPIFFE client",
			"The client_credentials grant is available only to clients authenticated with a SPIFFE credential.")
	}
	// The grant check comes first so a client without the grant cannot probe
	// its scope and resource lists.
	if !client.GetGrantTypes().Has(oauthproto.GrantTypeClientCredentials) {
		return reject(client.GetID(), oauth2.ErrUnauthorizedClient, "grant not permitted for association",
			"The client is not permitted to use the client_credentials grant.")
	}
	if err := grantPolicyScopes(requester, client.GetID(), client.GetScopes()); err != nil {
		return err
	}
	if err := server.GrantSingleResource(requester, client.Resources(), h.allowedAudiences); err != nil {
		slog.Debug("client_credentials request rejected",
			"client_id", client.GetID(), "reason", oauth2.ErrorToRFC6749Error(err).HintField)
		return errorsx.WithStack(err)
	}

	sess := session.New(client.SPIFFEID().String(), "", client.GetID(), session.UserClaims{})
	// A workload credential never links to an upstream IdP login; say so in
	// the token. See claimnames.NoUpstreamSessionKey.
	sess.JWTClaims.Extra[claimnames.NoUpstreamSessionKey] = true
	requester.SetSession(sess)
	if err := h.stock.HandleTokenEndpointRequest(ctx, requester); err != nil {
		return err
	}
	return capAtCredentialExpiry(requester, client)
}

// PopulateTokenEndpointResponse delegates access-token issuance to the stock
// handler after HandleTokenEndpointRequest has established the session.
func (h *Handler) PopulateTokenEndpointResponse(
	ctx context.Context, requester oauth2.AccessRequester, responder oauth2.AccessResponder,
) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}
	// Handle lowered the session expiry to the credential expiry. If that
	// instant passed since, fail closed rather than let the stock handler sign
	// a token whose exp is already in the past. A race inside the stock call
	// itself is accepted: it can only yield a token that is expired on arrival.
	if exp := requester.GetSession().GetExpiresAt(oauth2.AccessToken); !exp.IsZero() && !exp.After(time.Now()) {
		var id string
		if c := requester.GetClient(); c != nil {
			id = c.GetID()
		}
		return reject(id, oauth2.ErrInvalidGrant, "client credential expired before token issuance",
			"The client credential has expired.")
	}
	return h.stock.PopulateTokenEndpointResponse(ctx, requester, responder)
}

// capAtCredentialExpiry makes the access token live no longer than the SVID
// that authenticated the request. The provider derives both expires_in and the
// JWT exp from the session's access-token expiry, so lowering it is enough. An
// SVID that has already expired is refused, which also closes the one-minute
// leeway the JWT-SVID parser grants after exp.
func capAtCredentialExpiry(requester oauth2.AccessRequester, client *registration.AuthenticatedSPIFFEClient) error {
	expiry := client.CredentialExpiry()
	if !expiry.After(time.Now()) {
		return reject(client.GetID(), oauth2.ErrInvalidGrant, "client credential expired",
			"The client credential has expired.")
	}
	sess := requester.GetSession()
	if current := sess.GetExpiresAt(oauth2.AccessToken); current.IsZero() || expiry.Before(current) {
		sess.SetExpiresAt(oauth2.AccessToken, expiry.UTC())
	}
	return nil
}

func grantPolicyScopes(requester oauth2.AccessRequester, clientID string, permitted oauth2.Arguments) error {
	for _, scope := range requester.GetRequestedScopes() {
		if !slices.Contains(permitted, scope) {
			return reject(clientID, oauth2.ErrInvalidScope, "scope not permitted for association: "+scope,
				fmt.Sprintf("The requested scope %q is not permitted for this client.", scope))
		}
		requester.GrantScope(scope)
	}
	return nil
}

// reject logs the rejection reason at debug level, never the credential or
// request body, and returns base with a hint naming the cause.
func reject(clientID string, base *oauth2.RFC6749Error, reason, hint string) error {
	slog.Debug("client_credentials request rejected", "client_id", clientID, "reason", reason)
	return errorsx.WithStack(base.WithHint(hint))
}

var _ oauth2.TokenEndpointHandler = (*Handler)(nil)
