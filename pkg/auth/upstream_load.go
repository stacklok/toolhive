// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

// ErrUpstreamStorageUnavailable is matched (errors.Is) by the error
// AdmissionPolicy.LoadUpstreamTokens returns when the reader fails. The reader's
// own error is wrapped too. TokenValidator answers HTTP 503.
var ErrUpstreamStorageUnavailable = errors.New("load upstream credentials")

// ErrNilIdentity is returned by AdmissionPolicy.LoadUpstreamTokens when it is
// given a reader and a nil identity. It is a caller bug, so answer with a server
// error.
var ErrNilIdentity = errors.New("nil identity passed to LoadUpstreamTokens")

// ErrTokenIdentityMismatch is returned by AdmissionPolicy.LoadUpstreamTokens
// when t.Claims does not carry a non-empty string sub claim matching
// identity.Subject. It is a caller bug (passing a VerifiedToken and Identity
// that do not belong together), so answer with a server error.
var ErrTokenIdentityMismatch = errors.New("verified token subject does not match identity")

// ErrNoPlatformUser is matched (errors.Is) by the error
// AdmissionPolicy.LoadUpstreamTokens returns, without calling the reader, when
// the policy is bound to the embedded issuer, the identity's route is
// AdmissionRouteInteractive and identity.PlatformUserID is empty. Reading for
// no user could fall back to a user the context already carries, so the load
// fails closed. It does not wrap ErrUpstreamStorageUnavailable: storage is not
// at fault. TokenValidator never returns it, because there PlatformUserID is
// the required non-empty sub claim. For any other caller it is a bug, a missing
// user mapping, so answer with a server error rather than asking the client to
// sign in again.
var ErrNoPlatformUser = errors.New("interactive route has no platform user")

// ErrUpstreamReauthRequired is matched (errors.Is) by the *UpstreamReauthRequiredError
// that AdmissionPolicy.LoadUpstreamTokens returns when the token session has no
// usable upstream credential. TokenValidator answers HTTP 401 with an
// invalid_token challenge.
var ErrUpstreamReauthRequired = errors.New("upstream token re-authentication required")

// UpstreamReauthRequiredError reports a token session whose upstream credential
// cannot be used, so the client must sign in again. It never carries the tsid.
type UpstreamReauthRequiredError struct {
	// FailedProviders lists, sorted, the providers whose refresh failed. It is
	// empty when the cause is a session with no usable access token.
	FailedProviders []string
	// StoredProviders lists, sorted, the providers whose rows were still stored
	// when no provider had a usable access token. It is empty when the cause is
	// a failed refresh.
	StoredProviders []string
}

// Error implements error.
func (*UpstreamReauthRequiredError) Error() string {
	return ErrUpstreamReauthRequired.Error()
}

// Is reports whether target is ErrUpstreamReauthRequired.
func (*UpstreamReauthRequiredError) Is(target error) bool {
	return target == ErrUpstreamReauthRequired
}

// ErrUpstreamRefreshUnavailable is matched (errors.Is) by the
// *UpstreamRefreshUnavailableError that AdmissionPolicy.LoadUpstreamTokens
// returns when providers failed to refresh and every failure is transient.
// TokenValidator answers HTTP 503.
var ErrUpstreamRefreshUnavailable = errors.New("upstream token refresh temporarily unavailable")

// UpstreamRefreshUnavailableError reports a token session whose upstream
// refresh failed only transiently, such as with a network error, a timeout, or
// a 5xx or 429 from the provider's token endpoint
// (upstreamtoken.IsTransientRefreshFailure is true for every failure). The
// stored rows are kept, so the client must not be sent to sign in again. It
// never carries the tsid.
type UpstreamRefreshUnavailableError struct {
	// FailedProviders lists, sorted, the providers whose refresh failed.
	FailedProviders []string
}

// Error implements error.
func (*UpstreamRefreshUnavailableError) Error() string {
	return ErrUpstreamRefreshUnavailable.Error()
}

// Is reports whether target is ErrUpstreamRefreshUnavailable.
func (*UpstreamRefreshUnavailableError) Is(target error) bool {
	return target == ErrUpstreamRefreshUnavailable
}

// LoadUpstreamTokens loads the upstream credentials of the token session for an
// identity that Identity built from t, and fills identity.UpstreamTokens and
// identity.UpstreamIDTokens. TokenValidator calls it with the same effect.
//
// Call order: Identity, then overwrite identity.PlatformUserID if the caller
// maps users differently from the sub claim, then LoadUpstreamTokens. Call it
// on the same AdmissionPolicy value and the same VerifiedToken given to
// Identity. identity must be the non-nil value Identity returned, with only
// PlatformUserID changed; AdmissionRoute is read as is. A caller without a
// reader skips this function; Identity never sets SessionlessGrant for a token
// with a usable tsid, so the grant it set is already final. The function
// changes identity in place, so call it before the identity is placed in a
// context that other code can reach. The tsid is read
// from t.Claims, the raw verified claims, because Identity.Claims has it
// stripped. A nil reader makes the function do nothing and return nil, whatever
// identity is.
//
// The reader always receives the tsid; user-keyed storage resolves the user
// from the reader's context. Three cases decide that user:
//   - The policy is bound to the embedded issuer (its trimmed EmbeddedIssuer is
//     not empty) and the route is AdmissionRouteInteractive: the user is
//     identity.PlatformUserID, set on the context directly so no user already
//     on ctx can win. PlatformUserID must be non-empty;
//     otherwise the function returns ErrNoPlatformUser without calling the
//     reader.
//   - The policy is bound and the route is any other: the context carries no
//     user, so user-keyed storage never reads a row for a token that did not
//     sign in through the embedded server.
//   - The policy is unbound: the context is left alone. A canonical user that
//     ctx already carries wins. A reader that resolves the user with
//     CanonicalUserFromContext falls back to the identity's PlatformUserID,
//     while the embedded server's user-keyed storage sees no user and returns
//     upstreamtoken.ErrNoCanonicalUser.
//
// The identity is attached to the reader's context only. The function never
// publishes it to an IdentityHolder, so audit is not told about it; publishing
// is the caller's job (see WithIdentity).
//
// It returns nil on success, including when nothing was loaded: the token has
// no usable tsid, the reader returned a nil credentials map,
// AdmittedAfterExpiry is set on t or on identity (such an identity may only
// continue a call already running and needs no new credential; either one is
// enough, because skipping is the safe direction), or a bound policy's
// non-interactive route got upstreamtoken.ErrNoCanonicalUser from the reader,
// which there means "no session of the embedded server". On any other route or
// policy ErrNoCanonicalUser is a storage failure.
//
// A non-nil credentials map with no usable access token, an empty map included,
// is an *UpstreamReauthRequiredError, not success.
//
// t.AdmittedAfterExpiry is read as given. A verifier that admits an expired
// token must set it to the token's exact exp; Identity does not infer it.
//
// With a reader, a nil identity returns ErrNilIdentity, and a direct identity
// (AdmissionRouteDirect) is refused without mutating identity or calling the
// reader. If t.Claims["sub"] is
// not a non-empty string matching identity.Subject, the function fails closed:
// it returns ErrTokenIdentityMismatch without mutating identity or calling the
// reader. It returns an error that matches ErrNoPlatformUser in the case
// described above, or ErrUpstreamStorageUnavailable when the reader fails;
// TokenValidator answers 503 for storage failures. It returns an
// *UpstreamReauthRequiredError, which matches ErrUpstreamReauthRequired, when
// any provider failed to refresh or the session holds no usable access token
// for any provider. TokenValidator answers 401 with an invalid_token challenge.
// When providers failed to refresh and every failure is transient
// (upstreamtoken.IsTransientRefreshFailure), it returns an
// *UpstreamRefreshUnavailableError instead, which matches
// ErrUpstreamRefreshUnavailable, and TokenValidator answers 503.
// The function never writes a response and never chooses a challenge. The tsid
// appears only in DEBUG logs; this function never adds it to a returned error
// or a WARN line.
//
// UpstreamTokens holds the providers with an access token and UpstreamIDTokens
// the providers with an ID token. Both maps are non-nil after a load that found
// credentials.
//
// With a reader and a matching, non-direct token and identity, SessionlessGrant
// is final when the function returns, even on load errors: it is cleared if
// UpstreamTokens is already filled or the token has a usable tsid, whether or
// not the load runs. Identity already withholds it for a usable tsid; the
// clearing here covers a filled UpstreamTokens and a caller-built identity. A
// caller that loads credentials another way must clear it when it fills
// UpstreamTokens.
//
// Out of scope: the delegated route, whose credentials strategies read per
// request (a delegated token has no tsid, so nothing is loaded), and loading by
// user with no session.
func (p AdmissionPolicy) LoadUpstreamTokens(
	ctx context.Context, reader upstreamtoken.TokenReader, t VerifiedToken, identity *Identity,
) error {
	if reader == nil {
		return nil
	}
	if identity == nil {
		return ErrNilIdentity
	}
	if identity.AdmissionRoute == AdmissionRouteDirect {
		return errors.New("cannot load upstream tokens for a direct identity")
	}
	claims := jwt.MapClaims(t.Claims)
	if sub, ok := claims["sub"].(string); !ok || sub == "" || sub != identity.Subject {
		return ErrTokenIdentityMismatch
	}

	// Cleared before the load so a map the load fills always implies that
	// SessionlessGrant is false.
	if identity.UpstreamTokens != nil || hasUsableTSID(claims) {
		identity.SessionlessGrant = false
	}
	if !t.AdmittedAfterExpiry.IsZero() || !identity.AdmittedAfterExpiry.IsZero() {
		return nil
	}
	return p.loadUpstreamCredentials(ctx, reader, claims, identity)
}

func (p AdmissionPolicy) loadUpstreamCredentials(
	ctx context.Context, reader upstreamtoken.TokenReader, claims jwt.MapClaims, identity *Identity,
) error {
	tsid, ok := claims[claimnames.TokenSessionIDKey].(string)
	if !ok || tsid == "" {
		return nil
	}

	bound := strings.TrimSpace(p.EmbeddedIssuer) != ""
	interactive := identity.AdmissionRoute == AdmissionRouteInteractive

	if bound && interactive && identity.PlatformUserID == "" {
		return ErrNoPlatformUser
	}

	loadCtx := readerContext(ctx, identity, bound, interactive)

	creds, failed, err := reader.GetAllUpstreamCredentials(loadCtx, tsid)
	if err != nil {
		if !interactive && bound && errors.Is(err, upstreamtoken.ErrNoCanonicalUser) {
			slog.DebugContext(loadCtx, "no upstream credentials loaded on a non-interactive route",
				"route", identity.AdmissionRoute)
			return nil
		}
		// Log tsid at DEBUG only: it is credential-adjacent and must not leak
		// into WARN-level logs or returned error strings.
		slog.DebugContext(loadCtx, "load upstream credentials failed", "tsid", tsid, "error", err)
		return fmt.Errorf("%w: %w", ErrUpstreamStorageUnavailable, err)
	}

	// Conservative policy: any provider refresh failure rejects the entire
	// request. A per-backend check would need routing context not available here.
	// The answer is 401, unless every failure is transient: the rows are then
	// kept and the request fails as a service failure.
	if len(failed) > 0 {
		providers := slices.Sorted(maps.Keys(failed))
		if slices.ContainsFunc(slices.Collect(maps.Values(failed)), func(err error) bool {
			return !upstreamtoken.IsTransientRefreshFailure(err)
		}) {
			return &UpstreamReauthRequiredError{FailedProviders: providers}
		}
		return &UpstreamRefreshUnavailableError{FailedProviders: providers}
	}
	if creds == nil {
		return nil
	}

	accessTokens, idTokens := splitCredentials(creds)
	// A session with no usable access token for any provider is in the same
	// state as one whose refresh was refused: consumers can only deny it, and a
	// denial does not make the client sign in again.
	if len(accessTokens) == 0 {
		return &UpstreamReauthRequiredError{StoredProviders: slices.Sorted(maps.Keys(creds))}
	}
	identity.UpstreamTokens = accessTokens
	identity.UpstreamIDTokens = idTokens
	return nil
}

// readerContext attaches the identity to ctx without publishing it to an audit
// IdentityHolder, which WithIdentity would do. On a bound policy it also sets the
// canonical user key directly, so a user already on ctx never wins.
func readerContext(ctx context.Context, identity *Identity, bound, interactive bool) context.Context {
	loadCtx := context.WithValue(ctx, IdentityContextKey{}, identity)
	if !bound {
		return loadCtx
	}
	user := ""
	if interactive {
		user = identity.PlatformUserID
	}
	return context.WithValue(loadCtx, PlatformUserContextKey{}, user)
}

// splitCredentials projects creds into the providers with an access token and
// the providers with an ID token. A provider may carry either one alone.
func splitCredentials(
	creds map[string]upstreamtoken.UpstreamCredential,
) (accessTokens, idTokens map[string]string) {
	accessTokens = make(map[string]string, len(creds))
	idTokens = make(map[string]string, len(creds))
	for provider, cred := range creds {
		if cred.AccessToken != "" {
			accessTokens[provider] = cred.AccessToken
		}
		if cred.IDToken != "" {
			idTokens[provider] = cred.IDToken
		}
	}
	return accessTokens, idTokens
}
