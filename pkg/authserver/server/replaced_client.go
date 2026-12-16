// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import "context"

// replacedClientKey is the context key of a token request's ReplacedClient.
type replacedClientKey struct{}

// ReplacedClient records, for one token request, the client the OAuth2
// provider authenticated before a grant handler replaced the request's client
// with a server-minted one. The plain JWT-bearer grant does that: its
// redemption always installs a synthetic client, so after NewAccessRequest
// the request no longer names the client that authenticated. The token
// endpoint's audit reads the record to name the real client.
//
// A ReplacedClient is request-scoped and not safe for concurrent use.
type ReplacedClient struct {
	replaced bool
	id       string
}

// ContextWithReplacedClient returns ctx carrying an empty ReplacedClient, and
// that record, which RecordReplacedClient fills in when a handler running with
// the returned context replaces the request's client.
func ContextWithReplacedClient(ctx context.Context) (context.Context, *ReplacedClient) {
	rec := &ReplacedClient{}
	return context.WithValue(ctx, replacedClientKey{}, rec), rec
}

// RecordReplacedClient records on ctx's ReplacedClient, if it carries one,
// that the request's client was replaced, and the id of the client the
// provider had authenticated, or "" when no client proved its identity (none
// was sent, or a public client was only looked up by its id).
func RecordReplacedClient(ctx context.Context, authenticatedID string) {
	if rec, ok := ctx.Value(replacedClientKey{}).(*ReplacedClient); ok {
		rec.replaced, rec.id = true, authenticatedID
	}
}

// AuthenticatedID returns the id of the client the provider authenticated
// before the request's client was replaced, which is "" when it authenticated
// none, and whether the client was replaced at all. A nil record reports no
// replacement.
func (r *ReplacedClient) AuthenticatedID() (id string, replaced bool) {
	if r == nil {
		return "", false
	}
	return r.id, r.replaced
}
