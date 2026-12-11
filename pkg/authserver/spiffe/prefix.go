// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffeauth

import "strings"

const spiffePrefix = "spiffe:"

// HasSPIFFEPrefix reports whether s starts with "spiffe:", ignoring case. It is
// a plain prefix check, not a SPIFFE ID parse: any string in the namespace of
// SPIFFE IDs counts, whether or not it would parse as one.
//
// A token whose act.sub or sub is a SPIFFE ID must not be confusable with an
// OAuth client ID, so client IDs in this namespace are refused.
func HasSPIFFEPrefix(s string) bool {
	return len(s) >= len(spiffePrefix) && strings.EqualFold(s[:len(spiffePrefix)], spiffePrefix)
}
