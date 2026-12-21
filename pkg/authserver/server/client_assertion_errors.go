// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/token/jwt"
)

// privateKeyJWTAssertionType is the client_assertion_type for private_key_jwt
// client authentication (RFC 7523 section 2.2).
const privateKeyJWTAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// isPrivateKeyJWTRequest reports whether form asks for private_key_jwt client
// authentication with a client_assertion. A request that sets only the type
// without a client_assertion is handled separately in AuthenticateClient and
// refused as invalid_request (HTTP 400).
func isPrivateKeyJWTRequest(form url.Values) bool {
	return form.Get("client_assertion_type") == privateKeyJWTAssertionType && form.Get("client_assertion") != ""
}

type clientAssertionStoreFailureKey struct{}

type clientAssertionStoreFailure struct{ err error }

// RecordClientAssertionStoreFailure lets a storage backend report that it could
// not check or record a client assertion's jti for a reason other than a replay.
// Authelia wraps ClientAssertionJWTValid errors with ErrInvalidClient unless
// they satisfy IntrospectionServerFailure; recording storage failures on the
// context lets clientAssertionErrorStrategy uniformly surface backend errors as
// server_error (HTTP 500) across both the provider path and the clock-skew
// recovery path. Storage decorators must pass ctx through to the backend unchanged.
func RecordClientAssertionStoreFailure(ctx context.Context, err error) {
	if f, ok := ctx.Value(clientAssertionStoreFailureKey{}).(*clientAssertionStoreFailure); ok {
		f.err = err
	}
}

// NewClientAssertionStoreFailureContext returns a context on which
// RecordClientAssertionStoreFailure records, and a function that returns what
// was recorded (nil if nothing was). The client authentication strategy uses it
// around the provider; storage tests use it to check what a backend reports.
func NewClientAssertionStoreFailureContext(ctx context.Context) (context.Context, func() error) {
	failure := &clientAssertionStoreFailure{}
	return context.WithValue(ctx, clientAssertionStoreFailureKey{}, failure), func() error { return failure.err }
}

// clientAssertionErrorStrategy normalizes private_key_jwt client-assertion
// errors so rejected assertions surface as invalid_client (HTTP 401) per
// RFC 6749 section 5.2 while preserving ToolHive's documented wire contracts:
//
//   - A request that sets client_assertion_type without client_assertion is
//     refused with invalid_request (HTTP 400) per RFC 6749 section 5.2.
//   - JWT time-claim validation errors (wrapped inside ErrInvalidClient by
//     Authelia) receive ToolHive's documented iat/nbf/exp hint.
//   - Any invalid_request or jti_known error returned during assertion
//     verification is rewritten to invalid_client.
//   - Storage failures recorded via RecordClientAssertionStoreFailure surface
//     as server_error (HTTP 500) rather than an authentication verdict.
type clientAssertionErrorStrategy struct {
	next oauth2.ClientAuthenticationStrategy
}

func newClientAssertionErrorStrategy(next oauth2.ClientAuthenticationStrategy) oauth2.ClientAuthenticationStrategy {
	return &clientAssertionErrorStrategy{next: next}
}

func (s *clientAssertionErrorStrategy) AuthMethodsSupported(ctx context.Context) []string {
	return s.next.AuthMethodsSupported(ctx)
}

func (s *clientAssertionErrorStrategy) AuthenticateClient(
	ctx context.Context, r *http.Request, form url.Values, strategy oauth2.EndpointClientAuthStrategy,
) (oauth2.Client, string, error) {
	if form.Get("client_assertion_type") == privateKeyJWTAssertionType && form.Get("client_assertion") == "" {
		return nil, "", oauth2.ErrInvalidRequest.WithHint(
			"The request parameter 'client_assertion' must be set when using 'client_assertion_type' of " +
				"'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'.")
	}
	if !isPrivateKeyJWTRequest(form) {
		return s.next.AuthenticateClient(ctx, r, form, strategy)
	}
	ctx, storeFailure := NewClientAssertionStoreFailureContext(ctx)
	client, method, err := s.next.AuthenticateClient(ctx, r, form, strategy)
	if err == nil {
		return client, method, nil
	}
	if failure := storeFailure(); failure != nil {
		return nil, "", oauth2.ErrServerError.WithWrap(failure).WithDebug(failure.Error())
	}
	return client, method, mapClientAssertionError(err)
}

// isClientAssertionTimeError reports whether err is a JWT time-claim validation
// failure (expired, used before issued, or not valid yet) and nothing else.
func isClientAssertionTimeError(err error) bool {
	var valErr *jwt.ValidationError
	if errors.As(err, &valErr) && valErr.Errors != 0 {
		const timeFlags = jwt.ValidationErrorExpired | jwt.ValidationErrorIssuedAt | jwt.ValidationErrorNotValidYet
		return valErr.Errors&^timeFlags == 0
	}
	return false
}

func mapClientAssertionError(err error) error {
	if isClientAssertionTimeError(err) {
		return oauth2.ErrInvalidClient.
			WithHint("The 'client_assertion' claims could not be validated, check the iat, nbf and exp values.").
			WithWrap(err)
	}
	var rfcErr *oauth2.RFC6749Error
	if errors.As(err, &rfcErr) {
		switch rfcErr.ErrorField {
		case oauth2.ErrInvalidRequest.ErrorField, oauth2.ErrJTIKnown.ErrorField:
			return oauth2.ErrInvalidClient.WithHint(rfcErr.HintField).WithWrap(err)
		}
		return err
	}
	return err
}
