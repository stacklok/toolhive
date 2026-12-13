// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import "strings"

const joseMediaTypePrefix = "application/"

// MaxJWSHeaderLength is the longest protected header segment, in base64url
// characters, that JWS input from an unauthenticated caller may carry. JOSE
// libraries decode the header before any signature is checked, and an x5c
// member makes them parse every certificate in it, which costs far more
// memory than the header's own size. 8192 characters holds the usual alg,
// kid, typ and thumbprint members with plenty of room, or an x5c chain of a
// leaf and an intermediate certificate, which some client libraries attach
// although keys always come from the registered JWKS.
const MaxJWSHeaderLength = 8192

// JWSHeaderTooLong reports whether the protected header segment of the
// compact JWS token, the text before the first ".", is longer than
// MaxJWSHeaderLength. It decodes nothing, so callers can run it before a
// JOSE library parses the token.
func JWSHeaderTooLong(token string) bool {
	header, _, _ := strings.Cut(token, ".")
	return len(header) > MaxJWSHeaderLength
}

// IsJOSEType reports whether a JOSE "typ" header value names the given media
// type. Per RFC 7515 Section 4.1.9 the comparison is case-insensitive and the
// "application/" prefix is optional: a value without a "/" implies it. The
// prefix is ignored on either argument. An empty headerTyp or mediaType never
// matches, so a token with no typ header matches nothing.
func IsJOSEType(headerTyp, mediaType string) bool {
	typ := normalizeJOSEType(headerTyp)
	want := normalizeJOSEType(mediaType)
	return typ != "" && typ == want
}

// IsAuthorizationGrantJWT reports whether a JOSE typ header value names a JWT
// authorization grant: an ID-JAG or a WAG, compared per RFC 7515 Section 4.1.9.
// This is the deny-side predicate: a validator for access tokens or RFC 8693
// subject or actor tokens must refuse a token for which it is true
// (RFC 8725 Section 3.12).
func IsAuthorizationGrantJWT(typ string) bool {
	return IsJOSEType(typ, JWTTypeIDJAG) || IsJOSEType(typ, JWTTypeWAG)
}

func normalizeJOSEType(v string) string {
	v = strings.ToLower(v)
	if strings.HasPrefix(v, joseMediaTypePrefix) {
		return v[len(joseMediaTypePrefix):]
	}
	return v
}
