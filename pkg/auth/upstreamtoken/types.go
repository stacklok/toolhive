// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package upstreamtoken provides a service for managing upstream IDP token
// lifecycle, including transparent refresh of expired access tokens.
package upstreamtoken

//go:generate go run go.uber.org/mock/mockgen -destination=mocks/mock_token_reader.go -package=mocks github.com/stacklok/toolhive/pkg/auth/upstreamtoken TokenReader

import (
	"context"

	tokentypes "github.com/stacklok/toolhive/pkg/auth/upstreamtoken/types"
)

// UpstreamCredential is tokentypes.UpstreamCredential.
type UpstreamCredential = tokentypes.UpstreamCredential

// UserKeyedReader is tokentypes.UserKeyedReader.
type UserKeyedReader = tokentypes.UserKeyedReader

// TokenReader is tokentypes.TokenReader.
type TokenReader = tokentypes.TokenReader

// Service owns the upstream token lifecycle: read, refresh, error handling.
type Service interface {
	// GetValidTokens returns a valid upstream credential for a session and provider.
	// It transparently refreshes expired access tokens using the refresh token.
	// The providerName identifies which upstream provider's tokens to retrieve.
	//
	// Returns:
	//   - *UpstreamCredential on success
	//   - ErrSessionNotFound if no upstream tokens exist for the session/provider
	//   - ErrNoRefreshToken if the access token is expired and no refresh token is available
	//   - ErrRefreshFailed if the refresh attempt fails (e.g., revoked refresh token).
	//     When the upstream IdP definitively rejected the refresh (invalid_grant,
	//     or an equivalent code that oautherr.IsRejectedRefreshGrant accepts),
	//     the error also satisfies errors.Is(err, upstream.ErrGrantRejected);
	//     a network or 5xx failure does not. Any token endpoint answer also keeps
	//     its *oauth2.RetrieveError in the chain for the oautherr predicates; use
	//     IsRejectedRefreshGrant, not IsPermanentCredentialError, to decide
	//     whether the user must log in again.
	//
	// The returned UpstreamCredential.IDToken may be empty or expired. Callers that
	// PRESENT it as a credential (e.g. as the subject_token of an RFC 8693 token
	// exchange) must check its `exp` claim first or handle the resulting rejection;
	// callers that only READ ITS CLAIMS are unaffected by expiry. See
	// UpstreamCredential for details.
	GetValidTokens(ctx context.Context, sessionID, providerName string) (*UpstreamCredential, error)
}

// UserCredentialReader retrieves one user's upstream credential for one
// provider, independent of any login session.
type UserCredentialReader interface {
	// GetValidTokensForUser returns a valid upstream credential for userID and
	// providerName, refreshing an expired access token. It returns
	// ErrNeedsAuthorization when the user must connect the provider again,
	// ErrInvalidBinding for a row owned by another user, ErrSessionNotFound for
	// an empty userID, ErrNoCanonicalUser (passed through from storage, not a
	// missing connection) when the storage cannot resolve a user, and any other
	// error for an infrastructure failure.
	//
	// The read returns promptly when ctx ends; an in-flight detached refresh
	// can finish and persist the updated row in the background. Error text can
	// include detail the provider supplied: never return it to a client.
	// Wrapped causes stay reachable with errors.Is and errors.As. If ctx ends
	// while an expired access token is being refreshed, the error matches both
	// ErrRefreshFailed and ctx.Err().
	//
	// When only the ID token needed refreshing and the access token is still
	// live, a failed refresh, including invalid_grant, returns the stored
	// credential and is logged at WARN; needs-authorization follows once the
	// access token expires. If the stored access token has expired by the time
	// the refresh fails, the read returns the refresh error instead. The
	// exception is ctx ending during that refresh: the read then returns the
	// stored credential with no error, or, if the access token has expired in
	// the meantime, an error matching both ErrRefreshFailed and ctx.Err(). A
	// later failure of that refresh is logged once at WARN and backs off the
	// ID-token refresh while the access token is live, unless it reports the
	// row missing or owned by another user. A refresh after which the refresher
	// removed or cleared the row, because it could not save a rotated refresh
	// token, needs authorization at once, unless ctx ends during the refresh:
	// that read still returns the stored credential and the next read reports
	// needs-authorization. See InProcessService.GetValidTokensForUser for the
	// full contract.
	GetValidTokensForUser(ctx context.Context, userID, providerName string) (*UpstreamCredential, error)
}
