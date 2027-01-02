// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstreamtoken

import (
	"context"
	"errors"
	"net"

	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto/oautherr"
)

// IsTransientRefreshFailure reports whether a refresh failure, as returned in
// the failed map of GetAllUpstreamCredentials or by GetValidTokens, says nothing
// about the stored credential and leaves its row in place: the refresh was
// cancelled or timed out, a network error kept it from completing, the provider
// cannot serve requests yet (upstream.ErrUpstreamUnavailable), or the token
// endpoint answered with a status oautherr.IsTransientRetrieveError excuses
// (5xx, 429, or a 4xx that carries no OAuth error code). A later refresh of the
// same row can succeed, with the one exception below.
//
// Every other failure is not transient, including one with no recognizable
// cause. Neither is a failure that matches storage.ErrNotFound: the refresher
// adds it when it deleted the row, or cleared its refresh token, after it could
// not save a rotated refresh token, and the storage error that caused it rides
// in the same chain. When that cleanup fails as well, the refresher returns the
// storage error alone and the failure is transient if that error is. The row
// then still holds the refresh token the provider replaced, so the next refresh
// can end in the provider's rejection.
func IsTransientRefreshFailure(err error) bool {
	if errors.Is(err, storage.ErrNotFound) {
		return false
	}
	if retrieveErr, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		return oautherr.IsTransientRetrieveError(retrieveErr)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, upstream.ErrUpstreamUnavailable) {
		return true
	}
	_, ok := errors.AsType[net.Error](err)
	return ok
}
