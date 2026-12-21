// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import "strings"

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
