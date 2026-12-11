// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package deviceflow implements the RFC 8628 OAuth 2.0 Device Authorization
// Grant's token-endpoint handler.
package deviceflow

import (
	"context"
	"errors"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"

	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	authstorage "github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Compile-time check that Handler implements oauth2.TokenEndpointHandler.
var _ oauth2.TokenEndpointHandler = (*Handler)(nil)

// deviceFlowConfig is the narrow config surface this handler needs. The
// embedded *oauth2.Config on server.AuthorizationServerConfig satisfies this
// (its own no-context adapter methods of the same name would otherwise
// shadow the ctx-taking ones oauth2's provider interfaces require — see
// tokenexchange.FactoryWithSharedTrustedIssuerValidator's identical concern).
type deviceFlowConfig interface {
	oauth2.AccessTokenLifespanProvider
	oauth2.RefreshTokenLifespanProvider
}

// Handler implements oauth2's TokenEndpointHandler for RFC 8628's
// urn:ietf:params:oauth:grant-type:device_code grant.
//
// A device_code is single-use: HandleTokenEndpointRequest deletes it from
// DeviceStorage as soon as it observes DeviceRequestStatusAuthorized, before
// PopulateTokenEndpointResponse ever issues a token, so a device_code can
// never be redeemed twice.
type Handler struct {
	DeviceStorage authstorage.DeviceCodeStorage
	CoreStorage   hoauth2.CoreStorage
	Strategy      hoauth2.CoreStrategy
	Config        deviceFlowConfig
	// MinInterval is the minimum time a client must wait between polls
	// (RFC 8628 Section 3.5). A poll that arrives sooner is rejected with
	// slow_down.
	MinInterval time.Duration
}

// CanHandleTokenEndpointRequest returns true if the request's grant_type is
// the RFC 8628 device_code grant type.
func (*Handler) CanHandleTokenEndpointRequest(_ context.Context, requester oauth2.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(oauthproto.GrantTypeDeviceCode)
}

// CanSkipClientAuth always returns false: the device_code grant does not
// exempt the client from standard authentication. The client authenticates
// with whatever method it registered with, exactly as for every other grant;
// only grants that attach a synthetic, unregistered client (see
// storage.NewSyntheticClient) skip authentication, and this is not one of
// them.
func (*Handler) CanSkipClientAuth(_ context.Context, _ oauth2.AccessRequester) bool {
	return false
}

// GrantTypesSupported returns the grant types supported by this handler.
func (*Handler) GrantTypesSupported(_ context.Context) []string {
	return []string{oauthproto.GrantTypeDeviceCode}
}

// CodeChallengeMethodsSupported returns nil because this handler does not use PKCE.
func (*Handler) CodeChallengeMethodsSupported(_ context.Context) []string { return nil }

// IDTokenSigningAlgValuesSupported returns nil because this handler does not issue ID tokens.
func (*Handler) IDTokenSigningAlgValuesSupported(_ context.Context) []string { return nil }

// RFC8693TokenTypesSupported returns nil because this handler does not issue RFC 8693 tokens.
func (*Handler) RFC8693TokenTypesSupported(_ context.Context) []string { return nil }

// HandleTokenEndpointRequest validates the device_code, enforces the RFC
// 8628 polling contract (slow_down, authorization_pending, access_denied,
// expired_token), and — once the device request has been authorized —
// attaches a session and consumes (deletes) the device_code so it cannot be
// redeemed twice.
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, requester oauth2.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	client := requester.GetClient()
	if !client.GetGrantTypes().Has(oauthproto.GrantTypeDeviceCode) {
		return errorsx.WithStack(oauth2.ErrUnauthorizedClient.WithHint(
			"The OAuth 2.0 Client is not allowed to use authorization grant 'urn:ietf:params:oauth:grant-type:device_code'."))
	}

	deviceCode := requester.GetRequestForm().Get("device_code")
	if deviceCode == "" {
		return errorsx.WithStack(oauth2.ErrInvalidRequest.WithHint("The device_code parameter is missing."))
	}

	device, err := h.DeviceStorage.LoadDeviceRequestByDeviceCode(ctx, deviceCode)
	switch {
	case errors.Is(err, authstorage.ErrNotFound):
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The device_code is unknown or has already been redeemed."))
	case errors.Is(err, authstorage.ErrExpired):
		return errorsx.WithStack(ErrExpiredToken)
	case err != nil:
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
	}

	// A device_code presented by a client other than the one it was issued to
	// is treated identically to an unknown code: revealing that the code
	// exists but belongs to someone else would leak information to a client
	// guessing at codes.
	if device.ClientID != client.GetID() {
		return errorsx.WithStack(oauth2.ErrInvalidGrant.WithHint(
			"The device_code is unknown or has already been redeemed."))
	}

	if err := h.enforcePollInterval(ctx, device, deviceCode); err != nil {
		return err
	}

	switch device.Status {
	case authstorage.DeviceRequestStatusPending:
		return errorsx.WithStack(ErrAuthorizationPending)
	case authstorage.DeviceRequestStatusDenied:
		return errorsx.WithStack(oauth2.ErrAccessDenied)
	case authstorage.DeviceRequestStatusAuthorized:
		// Proceed below.
	default:
		return errorsx.WithStack(oauth2.ErrServerError.WithHintf("unrecognized device request status %q", device.Status))
	}

	h.attachSession(ctx, requester, client, device)

	// Consume the device_code now, before any token is issued, so a second
	// concurrent or replayed request for the same code always fails at the
	// LoadDeviceRequestByDeviceCode lookup above rather than racing
	// PopulateTokenEndpointResponse into issuing two tokens for one grant.
	if err := h.DeviceStorage.DeleteDeviceRequest(ctx, deviceCode); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
	}

	return nil
}

// attachSession builds and attaches the session for an authorized device
// request: identity, granted scopes/audience, and access/refresh token
// expiry (mirroring the provider's own authorization-code grant handler).
func (h *Handler) attachSession(
	ctx context.Context, requester oauth2.AccessRequester, client oauth2.Client, device *authstorage.DeviceRequest,
) {
	sess := session.New(device.ResolvedUserID, device.SessionID, device.ClientID, session.UserClaims{
		Name:  device.ResolvedUserName,
		Email: device.ResolvedUserEmail,
	})
	sess.VerifiedUpstream = device.VerifiedUpstream
	requester.SetSession(sess)

	for _, scope := range device.Scopes {
		requester.GrantScope(scope)
	}
	for _, aud := range device.Audience {
		requester.GrantAudience(aud)
	}

	deviceGrant := oauth2.GrantType(oauthproto.GrantTypeDeviceCode)
	atLifespan := oauth2.GetEffectiveLifespan(client, deviceGrant, oauth2.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	sess.SetExpiresAt(oauth2.AccessToken, time.Now().UTC().Add(atLifespan).Round(time.Second))

	if client.GetGrantTypes().Has(oauthproto.GrantTypeRefreshToken) {
		rtLifespan := oauth2.GetEffectiveLifespan(client, deviceGrant, oauth2.RefreshToken, h.Config.GetRefreshTokenLifespan(ctx))
		sess.SetExpiresAt(oauth2.RefreshToken, time.Now().UTC().Add(rtLifespan).Round(time.Second))
	}
}

// enforcePollInterval applies RFC 8628 Section 3.5's minimum polling
// interval. It records this poll's timestamp unconditionally — including on
// the slow_down path — so a client polling faster than MinInterval cannot
// reset its own window by polling again before the interval elapses.
func (h *Handler) enforcePollInterval(ctx context.Context, device *authstorage.DeviceRequest, deviceCode string) error {
	tooSoon := !device.LastPolledAt.IsZero() && time.Since(device.LastPolledAt) < h.MinInterval
	if err := h.DeviceStorage.UpdateDeviceRequestLastPolledAt(ctx, deviceCode, time.Now()); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
	}
	if tooSoon {
		return errorsx.WithStack(ErrSlowDown)
	}
	return nil
}

// PopulateTokenEndpointResponse issues the access token and, when the client
// is registered for the refresh_token grant, a refresh token.
func (h *Handler) PopulateTokenEndpointResponse(
	ctx context.Context, requester oauth2.AccessRequester, responder oauth2.AccessResponder,
) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return errorsx.WithStack(oauth2.ErrUnknownRequest)
	}

	access, accessSignature, err := h.Strategy.GenerateAccessToken(ctx, requester)
	if err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
	}

	var refresh, refreshSignature string
	if requester.GetClient().GetGrantTypes().Has(oauthproto.GrantTypeRefreshToken) {
		refresh, refreshSignature, err = h.Strategy.GenerateRefreshToken(ctx, requester)
		if err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
		}
	}

	if err := h.CoreStorage.CreateAccessTokenSession(ctx, accessSignature, requester.Sanitize([]string{})); err != nil {
		return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
	}
	if refreshSignature != "" {
		refreshReq := requester.Sanitize([]string{})
		if err := h.CoreStorage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, refreshReq); err != nil {
			return errorsx.WithStack(oauth2.ErrServerError.WithWrap(err))
		}
	}

	deviceGrant := oauth2.GrantType(oauthproto.GrantTypeDeviceCode)
	atLifespan := oauth2.GetEffectiveLifespan(
		requester.GetClient(), deviceGrant, oauth2.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	responder.SetAccessToken(access)
	responder.SetTokenType("bearer")
	responder.SetExpiresIn(expiresIn(requester, oauth2.AccessToken, atLifespan))
	responder.SetScopes(requester.GetGrantedScopes())
	if refresh != "" {
		responder.SetExtra("refresh_token", refresh)
	}

	return nil
}

// expiresIn mirrors the provider's own unexported helper of the same purpose
// (handler/oauth2/helper.go): it reports the session's actual expiry when
// one was set (HandleTokenEndpointRequest always sets one for AccessToken),
// falling back to defaultLifespan otherwise.
func expiresIn(r oauth2.Requester, tokenType oauth2.TokenType, defaultLifespan time.Duration) time.Duration {
	expiresAt := r.GetSession().GetExpiresAt(tokenType)
	if expiresAt.IsZero() {
		return defaultLifespan
	}
	return time.Until(expiresAt)
}
