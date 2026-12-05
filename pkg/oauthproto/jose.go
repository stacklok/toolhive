// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import "strings"

const joseMediaTypePrefix = "application/"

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
