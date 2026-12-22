// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// signedJWTAlgorithms lists the signing algorithms accepted for a subject
// token, an actor token or a JWT-bearer assertion. This restricts which
// algorithms the validators accept, preventing algorithm confusion attacks
// where an attacker might try to use a weaker algorithm.
var signedJWTAlgorithms = []jose.SignatureAlgorithm{
	jose.ES256,
	jose.ES384,
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.EdDSA,
}

// SignedJWTAlgorithms returns a copy of the signing algorithms ParseSignedJWT
// accepts.
func SignedJWTAlgorithms() []jose.SignatureAlgorithm {
	return slices.Clone(signedJWTAlgorithms)
}

// ParseSignedJWT parses a compact JWS with the accepted algorithms. It refuses
// a protected header longer than oauthproto.MaxJWSHeaderLength before go-jose
// decodes it, since subject tokens and assertions reach this parser before
// their signature is checked.
func ParseSignedJWT(rawToken string) (*jwt.JSONWebToken, error) {
	if oauthproto.JWSHeaderTooLong(rawToken) {
		// The caller answers with a generic error, so name the limit here.
		slog.Debug("refused JWT whose protected header is too long",
			"max_header_length", oauthproto.MaxJWSHeaderLength)
		return nil, fmt.Errorf("protected header exceeds %d characters", oauthproto.MaxJWSHeaderLength)
	}
	return jwt.ParseSigned(rawToken, signedJWTAlgorithms)
}

// AssertionType returns the raw JOSE typ header of a JWT-bearer assertion, or
// "" when it does not parse with ParseSignedJWT or carries other than exactly
// one signature. The value is not normalized. The token endpoint routes a
// JWT-bearer request to the ID-JAG handler exactly when this value is
// toolhive-core jose.JWTTypeIDJAG (tokenexchange's CanHandleTokenEndpointRequest of
// both JWT-bearer handlers, and JWTBearerHandler's CanSkipClientAuth), and
// the token endpoint's audit leaves exactly those requests to the ID-JAG
// events.
//
// The comparison is exact: "oauth-id-jag+jwt" is the spelling the ID-JAG
// draft requires of an issuer. RFC 7515 Section 4.1.9 would also treat a
// different case, or the "application/" prefix, as the same type, but
// redemption does not: such an assertion is not routed to the ID-JAG handler,
// and the plain handler refuses it with invalid_grant. That narrowness is
// intended and fails closed. A WAG is matched per RFC 7515 Section 4.1.9,
// which is safe because a WAG needs no client authentication, so every
// spelling lands in the plain handler either way. The deny side is the
// opposite for ID-JAG: rejecting an authorization grant JWT used as an access
// token calls toolhive-core's jose.IsAuthorizationGrant, which compares per
// RFC 7515 Section 4.1.9, so no spelling of the ID-JAG or WAG type passes as
// an access token. Revisit the exactness if an issuer is found to emit a
// variant spelling.
//
// It lives in this package, not in tokenexchange, because package handlers
// calls it and must not import tokenexchange and its dependencies.
func AssertionType(assertion string) string {
	parsed, err := ParseSignedJWT(assertion)
	if err != nil || len(parsed.Headers) != 1 {
		return ""
	}
	typ, _ := parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	return typ
}
