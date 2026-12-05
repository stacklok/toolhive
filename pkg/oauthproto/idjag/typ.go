// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package idjag

import "github.com/stacklok/toolhive/pkg/oauthproto"

// IsIDJAG reports whether a JOSE "typ" header value names the ID-JAG type. It
// is true for every RFC 7515 Section 4.1.9 spelling: the comparison ignores
// case and the "application/" prefix is optional.
//
// This is the requesting side's check of an IdP response. The deny side, which
// also covers WAGs, is oauthproto.IsAuthorizationGrantJWT.
func IsIDJAG(typ string) bool {
	return oauthproto.IsJOSEType(typ, oauthproto.JWTTypeIDJAG)
}
