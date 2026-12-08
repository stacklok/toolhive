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

// ErrUpstreamReauthRequired is matched (errors.Is) by the *UpstreamReauthRequiredError
// that AdmissionPolicy.LoadUpstreamTokens returns when the token session has no
// usable upstream credential. TokenValidator answers HTTP 401 with an
// invalid_token challenge.
var ErrUpstreamReauthRequired = errors.New(upstreamReauthRequired)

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

// LoadUpstreamTokens loads the upstream credentials of the token session for an
// identity that Identity built from t, and fills identity.UpstreamTokens and
// identity.UpstreamIDTokens. TokenValidator calls it with the same effect.
//
// Call order: Identity, then overwrite identity.PlatformUserID if the caller
// maps users differently from the sub claim, then LoadUpstreamTokens. Call it on
// the same AdmissionPolicy value and the same VerifiedToken given to Identity.
// identity must be the non-nil value Identity returned, with only PlatformUserID
// changed; AdmissionRoute is read as is. A caller without a reader skips this
// function, and then the SessionlessGrant that Identity set stands. The function
// changes identity in place, so call it before the identity is placed in a
// context that other code can reach. The tsid is read from t.Claims, the raw
// verified claims, because Identity.Claims has it stripped. A nil reader makes
// the function do nothing and return nil.
//
// The reader is keyed on identity.PlatformUserID rather than the sub claim. When
// the policy is bound to the embedded issuer (its trimmed EmbeddedIssuer is not
// empty) and the identity's route is AdmissionRouteInteractive, the canonical
// user in the reader's context is PlatformUserID. On a bound policy with any
// other route it is the empty string, so user-keyed storage never reads a row
// for a token that did not sign in through the embedded server. On an unbound
// policy the context is left alone: a canonical user that ctx already carries
// wins, and otherwise CanonicalUserFromContext falls back to the identity's
// PlatformUserID, which is in the reader's context through WithIdentity.
//
// It returns nil on success, including when nothing was loaded: the token has
// no usable tsid, the reader returned no credentials, AdmittedAfterExpiry is
// set (such an identity may only continue a call already running and needs no
// new credential), or a bound policy's non-interactive route got
// upstreamtoken.ErrNoCanonicalUser from the reader, which there means "no
// session of the embedded server". On any other route or policy
// ErrNoCanonicalUser is a storage failure.
//
// It returns an error that matches ErrUpstreamStorageUnavailable when the reader
// fails; TokenValidator answers 503. It returns an *UpstreamReauthRequiredError,
// which matches ErrUpstreamReauthRequired, when any provider failed to refresh,
// or when the session holds no usable access token for any provider;
// TokenValidator answers 401 with an invalid_token challenge. The function never
// writes a response and never chooses a challenge. The tsid appears only in
// DEBUG logs; this function never adds it to a returned error or a WARN line.
//
// UpstreamTokens holds the providers with an access token and UpstreamIDTokens
// the providers with an ID token. Both maps are non-nil after a load that found
// credentials.
//
// With a reader, SessionlessGrant is final when the function returns, whatever
// the error: it is cleared if UpstreamTokens is already filled or the token has a
// usable tsid, whether or not the load runs. A caller that loads credentials
// another way must do this itself.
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
	claims := jwt.MapClaims(t.Claims)

	// Cleared before the load so it holds on every return: a map the load fills
	// always implies a usable tsid.
	if identity.UpstreamTokens != nil || hasUsableTSID(claims) {
		identity.SessionlessGrant = false
	}
	if !t.AdmittedAfterExpiry.IsZero() {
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

	loadCtx := WithIdentity(ctx, identity)
	if bound {
		if interactive {
			loadCtx = WithPlatformUser(loadCtx, identity.PlatformUserID)
		} else {
			loadCtx = context.WithValue(loadCtx, PlatformUserContextKey{}, "")
		}
	}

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
	if len(failed) > 0 {
		return &UpstreamReauthRequiredError{FailedProviders: slices.Sorted(maps.Keys(failed))}
	}
	if creds == nil {
		return nil
	}

	accessTokens := make(map[string]string, len(creds))
	idTokens := make(map[string]string, len(creds))
	for provider, cred := range creds {
		// A provider may carry an ID token but no access token, or the reverse.
		if cred.AccessToken != "" {
			accessTokens[provider] = cred.AccessToken
		}
		if cred.IDToken != "" {
			idTokens[provider] = cred.IDToken
		}
	}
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
