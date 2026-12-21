// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"net/url"
	"strings"
)

// ToolHiveClientMetadataDocumentURL is the stable HTTPS URL where ToolHive's
// client metadata document is hosted. ToolHive presents this URL as its
// client_id to remote authorization servers that support CIMD. The URL must
// be live and serving the client metadata document before this feature can
// be used in production.
const ToolHiveClientMetadataDocumentURL = "https://toolhive.dev/oauth/client-metadata.json"

// IsClientIDMetadataDocumentURL returns true if clientID looks like a CIMD URL:
// any HTTPS URL, plus http://localhost, http://127.0.0.1, and http://[::1] URLs
// so that local development servers and integration tests can use plain
// httptest.Server instances without TLS setup. This is a shape check only:
// whether a plain-http loopback URL may actually be fetched is decided by the
// server's configuration (see cimd.FetchClientMetadataDocument), not by this
// predicate or by the client_id. DCR-issued IDs
// are always opaque strings that never begin with a URL scheme, so there is no
// risk of false positives. Do not tighten this to an exact match against
// ToolHiveClientMetadataDocumentURL — the embedded AS must accept CIMD URLs
// from third-party clients too.
//
// This predicate is also used by pkg/auth/remote/handler.go to decide whether to
// persist a client_id as DCR credentials or as a CIMD URL. The loopback HTTP
// acceptance is safe in that context: real DCR-issued client IDs are always opaque
// strings that never start with "http://", so no live deployment is affected.
func IsClientIDMetadataDocumentURL(clientID string) bool {
	if strings.HasPrefix(clientID, "https://") {
		return true
	}
	// Recognise loopback HTTP URLs (localhost, 127.0.0.1, [::1]) for local
	// development and integration testing. These are the only HTTP URLs that
	// FetchClientMetadataDocument / validateCIMDClientURL can accept, and only
	// when the server enables them.
	if strings.HasPrefix(clientID, "http://") {
		parsed, err := url.Parse(clientID)
		if err != nil {
			return false
		}
		return IsLoopbackHost(parsed.Host)
	}
	return false
}
