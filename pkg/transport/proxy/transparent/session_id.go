// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
)

// sessionQueryKeys are the query parameter names an MCP SSE server may use to carry
// the session id in its endpoint event. The list is owned by sessionbinding, so this
// proxy and every other site that reads a session carrier use the same spellings.
//
// Recognising only one spelling does not fail safe. extractSessionID treats an
// unrecognised carrier as an absent one and closes the stream, so the client never
// receives the endpoint event at all -- a total outage for that backend rather than
// a tightened check.
var sessionQueryKeys = sessionbinding.QueryKeys()

// requestSessionID resolves a request's session id from the Mcp-Session-Id header or
// any recognised query spelling (see sessionbinding.ResolveRequestID).
//
// Conflicting carriers, and case variants of a spelling, are refused rather than
// resolved to one of them. Returning an empty id is not an error -- it means the
// request names no session, which callers handle separately.
func requestSessionID(r *http.Request) (string, error) {
	return sessionbinding.ResolveRequestID(r)
}

// rewriteSessionQuery modifies only existing session query fields, preserving the
// byte representation and order of other query parameters. An empty ID strips them.
func rewriteSessionQuery(u *url.URL, id string) {
	parts := strings.Split(u.RawQuery, "&")
	kept := parts[:0]
	for _, part := range parts {
		key, _, _ := strings.Cut(part, "=")
		key, err := url.QueryUnescape(key)
		if err == nil && slices.Contains(sessionQueryKeys, key) {
			if id != "" {
				kept = append(kept, key+"="+url.QueryEscape(id))
			}
			continue
		}
		kept = append(kept, part)
	}
	u.RawQuery = strings.Join(kept, "&")
}

// mcpSessionNamespace is the UUID v5 namespace used when normalizing non-UUID
// Mcp-Session-Id values received from upstream MCP servers.
var mcpSessionNamespace = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8") // RFC 4122 URL namespace

// normalizeSessionID returns id unchanged if it is a UUID in canonical form
// (uuid.UUID.String(), lowercase with hyphens). Every other value, including
// "{...}", "urn:uuid:..." and uppercase spellings of a UUID, maps to a
// deterministic UUID v5 of its exact bytes. The result is always canonical,
// which the Redis session store requires, and distinct upstream tokens stay
// distinct sessions: two spellings of one UUID never share a record.
//
// The mapping is stable: the same external id always produces the same UUID,
// so the proxy can look up and delete sessions without maintaining a separate
// reverse-mapping table.
func normalizeSessionID(id string) string {
	if parsed, err := uuid.Parse(id); err == nil && parsed.String() == id {
		return id
	}
	return uuid.NewSHA1(mcpSessionNamespace, []byte(id)).String()
}
