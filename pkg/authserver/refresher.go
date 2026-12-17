// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// refreshTimeout bounds how long a singleflight-deduplicated token refresh
// may take before being cancelled. It is deliberately detached from the
// triggering request's context so that waiting callers are not abandoned.
const refreshTimeout = 30 * time.Second

// upstreamStoreMaxAttempts is the maximum number of attempts to store refreshed
// upstream tokens before giving up.
const upstreamStoreMaxAttempts = 3

// upstreamStoreRetryBackoff is the fixed delay between store retry attempts.
const upstreamStoreRetryBackoff = 50 * time.Millisecond

// upstreamDeleteTimeout bounds how long the best-effort per-provider delete may
// take. A fresh detached context is used so a ctx deadline/cancel on the store
// attempts does not also kill the delete, which would leave the stale row behind.
const upstreamDeleteTimeout = 5 * time.Second

// upstreamConflictReadTimeout bounds the single re-read resolveConcurrentRefreshConflict
// performs after a CAS conflict. It is deliberately much shorter than refreshTimeout:
// the caller of RefreshAndStore is already blocked on refreshTimeout (30s) via the
// detached refreshCtx passed in here, so reusing refreshTimeout for this read would
// stack a second independent 30s window on top — doubling the worst-case wait for no
// benefit, since a single GetUpstreamTokens call needs nowhere near that budget.
const upstreamConflictReadTimeout = 5 * time.Second

// upstreamTokenRefresher implements storage.UpstreamTokenRefresher by wrapping
// a set of upstream OAuth2Providers (keyed by provider name) and
// UpstreamTokenStorage (for persisting the refreshed tokens). On each refresh
// call it dispatches to the correct provider based on the expired token's
// ProviderID.
//
// Two layers cooperate to coordinate redeeming a single-use, rotating upstream
// refresh token under concurrency:
//   - sfGroup deduplicates concurrent refreshes by the opaque storage-row
//     identity returned by UpstreamTokenStorage, but only WITHIN THIS PROCESS
//     — it saves redundant upstream calls and redis round-trips when this
//     process alone receives several concurrent requests for the same row.
//   - CompareAndSwapUpstreamTokens (see refreshAndStore) makes the STORED row
//     deterministic ACROSS PROCESSES: every write is conditioned on the refresh
//     token this call redeemed still being the one stored, so a replica whose
//     write loses a cross-process race fails instead of clobbering a winning
//     replica's rotated token with a stale one. This is a storage-ordering
//     guarantee, not a guarantee that the redemption itself was safe: both
//     replicas still call the upstream provider before either writes, so a
//     strict single-use-rotation provider (RFC 9700 §4.14.2 replay detection)
//     can still see this as two redemptions of the same refresh token and
//     revoke the grant regardless of which write wins here — see
//     docs/arch/11-auth-server-storage.md's "Refresh Coordination Scope" for
//     the provider-behavior-dependent discussion. singleflight is an
//     optimization layered on top of the CAS guarantee, not a substitute for it.
type upstreamTokenRefresher struct {
	providers            map[string]upstream.OAuth2Provider
	storage              storage.UpstreamTokenStorage
	refreshTokenLifespan time.Duration
	sfGroup              singleflight.Group
	// rejected remembers refresh tokens the IdP rejected; see redeem. It may be nil.
	rejected *rejectedRefreshes
	// clientGeneration counts client registration switches; see
	// bumpClientGeneration. The zero value is usable.
	clientGeneration atomic.Uint64
	// userKeyed is set when storage is the user-keyed layer, which reads the
	// canonical user from the context on every call.
	userKeyed bool
	// audit writes one event for each refresh that reaches the IdP. The
	// zero value writes none.
	audit upstreamAudit
}

// bumpClientGeneration makes every rejection remembered so far stop matching.
// server.UpdateUpstreamClientCredentials calls it once a provider has swapped
// its client registration, because an IdP may answer invalid_grant for a
// refresh token issued to another client (RFC 6749 section 5.2).
//
// redeem reads the generation before it calls the IdP and uses that value for
// both the lookup and the add. Bumping after the swap therefore files a call
// that raced the swap under the old generation, which costs at most one extra
// IdP call later, and never files a rejection from the old client under the
// new generation. One counter serves all providers: switches are rare, and a
// switch costs the other providers one IdP call each.
func (r *upstreamTokenRefresher) bumpClientGeneration() {
	r.clientGeneration.Add(1)
}

// Compile-time check that upstreamTokenRefresher implements storage.UpstreamTokenRefresher.
var _ storage.UpstreamTokenRefresher = (*upstreamTokenRefresher)(nil)

// RefreshAndStore validates deterministic input errors before resolving the
// opaque storage-row identity used to deduplicate a refresh within this process.
// The leader re-reads that row under a detached timeout so it never redeems a
// stale refresh token supplied by a caller. It only short-circuits on that
// re-read when the row is unexpired AND differs from the caller's row, i.e.
// another caller already refreshed it. A storage backend that returns tokens
// without checking expiry does not fool it into skipping the refresh, and a
// caller that deliberately refreshes a still-current row (e.g. because its ID
// token expired before its access token) gets a real upstream refresh.
func (r *upstreamTokenRefresher) RefreshAndStore(
	ctx context.Context,
	sessionID string,
	expired *storage.UpstreamTokens,
) (*storage.UpstreamTokens, error) {
	if expired == nil {
		return nil, errors.New("expired tokens are required")
	}
	if expired.RefreshToken == "" {
		return nil, errors.New("no refresh token available for upstream token refresh")
	}
	if _, ok := r.providers[expired.ProviderID]; !ok {
		return nil, fmt.Errorf("no upstream provider configured for %q", expired.ProviderID)
	}

	ctx, err := r.withCanonicalUser(ctx, expired)
	if err != nil {
		return nil, err
	}

	rowID, err := r.storage.ResolveUpstreamTokenRowID(ctx, sessionID, expired.ProviderID)
	if err != nil {
		return nil, err
	}
	if rowID == "" {
		return nil, errors.New("upstream token row ID cannot be empty")
	}

	result, err, _ := r.sfGroup.Do(string(rowID), func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
		defer cancel()

		return r.refreshFromAuthoritativeRow(refreshCtx, sessionID, rowID, expired)
	})
	if err != nil {
		return nil, err
	}
	refreshed, ok := result.(*storage.UpstreamTokens)
	if !ok || refreshed == nil {
		return nil, errors.New("unexpected nil result from upstream token refresh")
	}
	refreshedCopy := *refreshed
	return &refreshedCopy, nil
}

// redeem refreshes row through refreshAndStore, except that a refresh token the
// IdP already rejected from this process is not sent again: a new error
// describing the remembered rejection is returned instead. The memory holds
// ErrGrantRejected results for which rotatedElsewhere did not return a
// successor (it also returns nil on a failed re-read, ErrNotFound, or an
// expired successor), so transient failures and other OAuth error codes are
// always retried. An entry is keyed on the row, the client registration generation
// read before the IdP call, and a digest of the row's refresh token, access
// token and access token expiry. It runs inside the singleflight group for
// rowID, so the check and the add do not race within a process. The row is
// never written on a rejection.
//
// A ctx marked with withoutRememberedRejections skips the lookup and asks the
// IdP, and a fresh rejection is still remembered. A marked caller that joins a
// singleflight call already in flight for the row gets that call's result,
// which may be a remembered rejection; callers that act on a rejection must
// check isRememberedRejection, as the refresh grant guard does. See
// skipRememberedRejectionsKey.
func (r *upstreamTokenRefresher) redeem(
	ctx context.Context,
	sessionID string,
	rowID storage.UpstreamTokenRowID,
	row *storage.UpstreamTokens,
) (*storage.UpstreamTokens, error) {
	if row.RefreshToken == "" {
		return r.refreshAndStore(ctx, sessionID, row)
	}
	generation := r.clientGeneration.Load()
	if !skipsRememberedRejections(ctx) {
		if rejection := r.rejected.lookup(generation, rowID, row); rejection != nil {
			// session_id is credential-adjacent, so it is logged at DEBUG only.
			slog.Debug("upstream refresh token already rejected; not calling the provider again",
				"provider_id", row.ProviderID,
				"session_id", sessionID,
			)
			return nil, rejection
		}
	}
	refreshed, err := r.refreshAndStore(ctx, sessionID, row)
	if err != nil && errors.Is(err, upstream.ErrGrantRejected) {
		r.rejected.add(generation, rowID, row, err)
	}
	return refreshed, err
}

// refreshFromAuthoritativeRow runs inside the singleflight leader. It re-reads
// the row and either returns the row another caller already refreshed or
// refreshes the re-read row. With user-keyed storage the re-read goes through
// the wrapper, which refuses a row owned by another user (ErrInvalidBinding).
func (r *upstreamTokenRefresher) refreshFromAuthoritativeRow(
	ctx context.Context, sessionID string, rowID storage.UpstreamTokenRowID, expired *storage.UpstreamTokens,
) (any, error) {
	authoritative, readErr := r.storage.GetUpstreamTokens(ctx, sessionID, expired.ProviderID)
	if readErr == nil {
		// Some storage implementations may return tokens without checking
		// access-token expiry (the interface does not require it; see
		// storage.UpstreamTokenStorage.GetUpstreamTokens). Only short-circuit
		// when the re-read row is actually unexpired; otherwise fall through
		// and refresh using it as the authoritative row.
		if authoritative == nil {
			return nil, fmt.Errorf(
				"upstream token row missing on re-read for provider %q", expired.ProviderID,
			)
		}
		if !authoritative.IsExpired(time.Now()) && rowChanged(expired, authoritative) {
			return authoritative, nil
		}
		return r.redeem(ctx, sessionID, rowID, authoritative)
	}
	if !errors.Is(readErr, storage.ErrExpired) || authoritative == nil {
		return nil, readErr
	}
	return r.redeem(ctx, sessionID, rowID, authoritative)
}

// withCanonicalUser makes the user-keyed storage layer address the row's owner.
// The context user is only filled in when absent; an explicitly empty one or a
// different one is refused so a caller of the exported refresher cannot refresh
// another user's row. It returns
// ctx unchanged when the storage is not user-keyed.
func (r *upstreamTokenRefresher) withCanonicalUser(
	ctx context.Context, expired *storage.UpstreamTokens,
) (context.Context, error) {
	if !r.userKeyed {
		return ctx, nil
	}
	if ctxUser, ok := identity.CanonicalUserFromContext(ctx); ok {
		if ctxUser == "" {
			return nil, storage.ErrNoCanonicalUser
		}
		if ctxUser != expired.UserID {
			return nil, fmt.Errorf("upstream token row belongs to a different user: %w", storage.ErrInvalidBinding)
		}
		return ctx, nil
	}
	if expired.UserID == "" {
		return nil, storage.ErrNoCanonicalUser
	}
	return identity.WithCanonicalUser(ctx, expired.UserID), nil
}

// refreshAndStore performs the actual token refresh and storage write.
func (r *upstreamTokenRefresher) refreshAndStore(
	ctx context.Context,
	sessionID string,
	expired *storage.UpstreamTokens,
) (*storage.UpstreamTokens, error) {
	if expired.RefreshToken == "" {
		return nil, errors.New("no refresh token available for upstream token refresh")
	}

	slog.Debug("attempting upstream token refresh",
		"session_id", sessionID,
		"provider_id", expired.ProviderID,
	)

	// Look up the provider that issued this token
	provider, ok := r.providers[expired.ProviderID]
	if !ok {
		return nil, fmt.Errorf("no upstream provider configured for %q", expired.ProviderID)
	}

	// Refresh tokens via the upstream provider. This runs once per real
	// refresh: deduplicated callers wait on the singleflight leader, and a
	// remembered rejection never gets here, so each call writes at most one
	// event: a failure here, or, once the outcome of storing the new tokens is
	// known, a success or a storage error below.
	newTokens, err := provider.RefreshTokens(ctx, expired.RefreshToken, expired.UpstreamSubject)
	if err != nil {
		if errors.Is(err, upstream.ErrGrantRejected) {
			if winner := r.rotatedElsewhere(ctx, sessionID, expired); winner != nil {
				// Another replica's refresh won and wrote its own event; this
				// rejection is the expected answer to the losing redemption.
				return winner, nil
			}
		}
		r.audit.refreshed(ctx, r.auditSessionID(sessionID), expired, err)
		return nil, fmt.Errorf("upstream token refresh failed: %w", err)
	}

	// Defensive re-anchor of SessionExpiresAt: the post-PR callback write sets
	// SessionExpiresAt unconditionally so it can be carried forward here as a
	// storage TTL bound. Pre-PR rows persisted without that field decode as
	// zero. If such a legacy row is refreshed and the upstream rotation drops
	// expires_in, both ExpiresAt and SessionExpiresAt would be zero, the row
	// would be stored without any TTL bound, and the Memory backend would
	// retain it indefinitely. Re-anchor to now+RefreshTokenLifespan to restore
	// the invariant. The Redis 30-day per-key TTL also caps the legacy
	// behavior, but Memory has no such backstop.
	//
	// With user-keyed storage the wrapper's userRowForWrite clears
	// SessionExpiresAt when ExpiresAt is zero, unless the user is synthetic, so
	// the re-anchored value is dropped on write for real users and kept for
	// synthetic ones.
	sessionExpiresAt := expired.SessionExpiresAt
	if sessionExpiresAt.IsZero() && newTokens.ExpiresAt.IsZero() {
		sessionExpiresAt = time.Now().Add(r.refreshTokenLifespan)
		slog.Debug("re-anchored zero SessionExpiresAt on refresh of legacy upstream token row",
			"session_id", sessionID,
			"provider_id", expired.ProviderID,
			"refresh_token_lifespan", r.refreshTokenLifespan,
		)
	}

	// Build updated storage tokens preserving binding fields from the original
	updated := &storage.UpstreamTokens{
		ProviderID:       expired.ProviderID,
		AccessToken:      newTokens.AccessToken,
		RefreshToken:     newTokens.RefreshToken,
		IDToken:          newTokens.IDToken,
		ExpiresAt:        newTokens.ExpiresAt,
		SessionExpiresAt: sessionExpiresAt,
		UserID:           expired.UserID,
		UpstreamSubject:  expired.UpstreamSubject,
		ClientID:         expired.ClientID,
	}

	// Detect rotation BEFORE the old-RT backfill below so the original
	// (provider-issued) value is compared, not the backfilled fallback.
	rotated := updated.RefreshToken != "" && updated.RefreshToken != expired.RefreshToken

	// If the provider didn't rotate the refresh token, keep the original.
	if updated.RefreshToken == "" {
		updated.RefreshToken = expired.RefreshToken
	}

	// OIDC Core 1.0 §12.2 permits but does not require a new id_token on refresh.
	// When the provider omits one, keep the ID token captured at the initial login
	// so it is not erased from storage. The write below replaces the whole row,
	// so without this the persisted IDToken would be overwritten with "" and the
	// original login ID token would be lost for the remainder of the session.
	// Mirrors the RefreshToken carry-forward above.
	if updated.IDToken == "" {
		updated.IDToken = expired.IDToken
	}

	// expectedRefreshToken is the value this call actually redeemed with the
	// upstream provider. Writing through CompareAndSwapUpstreamTokens (rather
	// than an unconditional StoreUpstreamTokens) makes the STORED row
	// deterministic when another process — a different replica of this auth
	// server sharing this storage — is redeeming the same refresh token
	// concurrently: only the replica whose expected value still matches the
	// stored row may write, so a losing replica cannot clobber the winner's
	// rotated token with its own now-stale redemption. This orders the writes;
	// it does not by itself guarantee the upstream provider accepts both
	// redemptions (see the type-level doc comment above).
	expectedRefreshToken := expired.RefreshToken

	if err := r.compareAndSwapWithRetry(ctx, sessionID, expired.ProviderID, expectedRefreshToken, updated); err != nil {
		if errors.Is(err, storage.ErrConcurrentRefresh) {
			winner, conflictErr := r.resolveConcurrentRefreshConflict(ctx, sessionID, expired.ProviderID)
			if conflictErr != nil {
				r.audit.refreshStoreFailed(ctx, r.auditSessionID(sessionID), expired)
				return nil, conflictErr
			}
			// Another replica's refresh won the race and wrote its own event.
			return winner, nil
		}

		if !rotated {
			// The old refresh token is still valid in storage; the caller can
			// proceed with the refreshed access token for this request.
			slog.Warn("failed to persist refreshed upstream tokens; old refresh token still valid",
				"provider_id", expired.ProviderID,
				"error", err,
			)
			// Log session_id at DEBUG only; it is credential-adjacent.
			slog.Debug("upstream token persist failure session", "session_id", sessionID)
			r.audit.refreshed(ctx, r.auditSessionID(sessionID), expired, nil)
			return updated, nil
		}

		cleanupErr := r.cleanupAfterRotatedPersistFailure(ctx, sessionID, expired, err)
		r.audit.refreshStoreFailed(ctx, r.auditSessionID(sessionID), expired)
		return nil, cleanupErr
	}
	r.audit.refreshed(ctx, r.auditSessionID(sessionID), expired, nil)

	slog.Debug("upstream tokens refreshed successfully",
		"session_id", sessionID,
		"provider_id", expired.ProviderID,
	)

	return updated, nil
}

// auditSessionID returns the token session id an upstream refresh event names
// for sessionID: sessionID itself, or "" with user-keyed storage, where rows
// belong to the user rather than to a token session and sessionID is only the
// storage key of the user's rows, which the event's actor already names.
func (r *upstreamTokenRefresher) auditSessionID(sessionID string) string {
	if r.userKeyed {
		return ""
	}
	return sessionID
}

// cleanupAfterRotatedPersistFailure runs when the IdP rotated the refresh token
// but the rotation could not be persisted, and returns the error for the
// caller. The old refresh token is now dead in storage and would trigger
// reuse-detection lockout on the next refresh attempt.
//
// Residual window: if the process crashes here, the dead old RT stays in
// storage. ErrNotFound on the next refresh attempt forces re-auth, which
// is the backstop. Store-intent-before-redeem is out of scope for this fix.
func (r *upstreamTokenRefresher) cleanupAfterRotatedPersistFailure(
	ctx context.Context, sessionID string, expired *storage.UpstreamTokens, err error,
) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), upstreamDeleteTimeout)
	defer cancel()
	if r.userKeyed {
		return r.clearDeadRefreshToken(cleanupCtx, sessionID, expired, err)
	}
	if delErr := r.storage.DeleteUpstreamTokensForProvider(cleanupCtx, sessionID, expired.ProviderID); delErr != nil {
		slog.Error("failed to delete stale upstream token row after rotation persist failure",
			"provider_id", expired.ProviderID,
			"error", delErr,
		)
		// Log session_id at DEBUG only; it is credential-adjacent.
		slog.Debug("stale upstream token row delete failure session", "session_id", sessionID)
		return fmt.Errorf(
			"failed to persist rotated upstream refresh token for provider %q: %w",
			expired.ProviderID, err,
		)
	}
	// The row is gone, so the error also matches storage.ErrNotFound: callers
	// that classify by cause can tell "connection removed, authorize again"
	// from a transient failure on a row that still exists.
	return fmt.Errorf(
		"failed to persist rotated upstream refresh token for provider %q; row deleted: %w: %w",
		expired.ProviderID, storage.ErrNotFound, err,
	)
}

// clearDeadRefreshToken is the user-keyed form of the cleanup. The row is
// shared by all of the user's clients, so it is never deleted: the dead
// refresh token is cleared, and the access token expired, by compare-and-swap
// against the value this call redeemed. If a sign-in or another refresh
// stored a different token in the meantime the swap fails and that row is
// kept.
//
// Accepted race: a sign-in that carried the same dead refresh token forward
// between the redemption and this swap loses that token (it is dead anyway),
// and its fresh access token is replaced by the expired one; the user signs in
// once more. The upstream refresh guard documents the same shape.
func (r *upstreamTokenRefresher) clearDeadRefreshToken(
	ctx context.Context, sessionID string, expired *storage.UpstreamTokens, err error,
) error {
	cleared := *expired
	cleared.RefreshToken = ""
	// Expire the access token as well, so the connection needs authorization
	// at once, as it does when the row is deleted. A row whose upstream gave no
	// expires_in has a zero ExpiresAt and no storage lifetime, and would
	// otherwise be served without ever being refreshed.
	cleared.ExpiresAt = time.Now()
	casErr := r.storage.CompareAndSwapUpstreamTokens(
		ctx, sessionID, expired.ProviderID, expired.RefreshToken, &cleared)
	switch {
	case casErr == nil:
		// The row still exists but no longer holds a usable refresh token. The
		// error still matches storage.ErrNotFound so the per-user reader and
		// the refresh guard classify it as "authorize again", as they do for a
		// deleted row. The row's access token is expired too, so this holds
		// whether the caller was refreshing an expired access token or only an
		// expired ID token.
		return fmt.Errorf(
			"failed to persist rotated upstream refresh token for provider %q; refresh token cleared: %w: %w",
			expired.ProviderID, storage.ErrNotFound, err,
		)
	case errors.Is(casErr, storage.ErrConcurrentRefresh):
		slog.Warn("failed to persist rotated upstream refresh token; a newer token is stored and kept",
			"provider_id", expired.ProviderID,
			"error", err,
		)
	default:
		slog.Error("failed to clear dead upstream refresh token after rotation persist failure",
			"provider_id", expired.ProviderID,
			"error", casErr,
		)
		// Log session_id at DEBUG only; it is credential-adjacent.
		slog.Debug("dead upstream refresh token clear failure session", "session_id", sessionID)
	}
	return fmt.Errorf(
		"failed to persist rotated upstream refresh token for provider %q: %w",
		expired.ProviderID, err,
	)
}

// resolveConcurrentRefreshConflict is reached after CompareAndSwapUpstreamTokens
// returns storage.ErrConcurrentRefresh: the stored refresh token no longer
// matched the value this call redeemed with. That mismatch has two distinct
// causes this function must tell apart on re-read, not just to pick the right
// return value but to log something a human can act on:
//   - Another process (typically a different replica of this auth server)
//     redeemed and persisted a rotation of the same row first. This IS a
//     genuine lost race, worth surfacing loudly.
//   - The row no longer exists at all — deleted by a logout, evicted by TTL,
//     or never created. This is NOT a race: nothing else needed to "win"
//     against this call, the row was simply gone before the write. Logging it
//     the same as the case above would send whoever is on call chasing a
//     concurrency bug that didn't happen.
//
// The re-read result decides which happened: an unexpired row means the other
// process's write is the correct result to hand back to this call — this
// call's own redemption produced a token pair the IdP (or the winning
// replica) already superseded, so it must not be used or written. A read that
// comes back storage.ErrNotFound means the row is gone; CompareAndSwapUpstreamTokens
// correctly refused to resurrect it (StoreUpstreamTokens would not have). Any
// other outcome (still expired, or a genuine read error) is ambiguous and
// treated as the loss it most likely is. In every non-recoverable case the
// refresh token this call redeemed is unusable going forward — dead at the
// IdP if it enforces single-use, and either superseded or deliberately absent
// in storage — so the caller must surface an error rather than retry the same
// redemption.
func (r *upstreamTokenRefresher) resolveConcurrentRefreshConflict(
	ctx context.Context, sessionID, providerID string,
) (*storage.UpstreamTokens, error) {
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), upstreamConflictReadTimeout)
	defer cancel()

	winner, err := r.storage.GetUpstreamTokens(readCtx, sessionID, providerID)
	if err == nil && winner != nil && !winner.IsExpired(time.Now()) {
		slog.Debug("lost concurrent upstream token refresh race; using winning replica's tokens",
			"session_id", sessionID,
			"provider_id", providerID,
		)
		return winner, nil
	}

	if errors.Is(err, storage.ErrNotFound) {
		slog.Warn("upstream token row no longer exists after a concurrent-refresh conflict; "+
			"this is expected on logout or TTL eviction and is not necessarily a lost race",
			"provider_id", providerID,
		)
	} else {
		slog.Error("lost concurrent upstream token refresh race and re-read found no usable winner; "+
			"the redeemed refresh token is unrecoverable for this attempt",
			"provider_id", providerID,
			"error", err,
		)
	}
	// Log session_id at DEBUG only; it is credential-adjacent.
	slog.Debug("concurrent upstream token refresh conflict session", "session_id", sessionID)
	if err != nil {
		return nil, fmt.Errorf(
			"concurrent upstream token refresh for provider %q: %w: %w",
			providerID, storage.ErrConcurrentRefresh, err,
		)
	}
	return nil, fmt.Errorf(
		"concurrent upstream token refresh for provider %q: %w",
		providerID, storage.ErrConcurrentRefresh,
	)
}

// rotatedElsewhere is consulted when the upstream provider rejected this
// call's refresh token (upstream.ErrGrantRejected). A rotating provider answers
// that way to the replica that loses a cross-process refresh race (singleflight
// only deduplicates within this process), even though the winner has already
// stored a valid row. If the stored row now holds a different refresh token
// and an unexpired access token, that row is the result to use, so a lost race
// is not reported as a dead upstream credential.
//
// "Another process refreshed" is tested by refresh-token inequality, unlike
// rowChanged, which also compares the access token, ID token and expiry. The
// rejection is of the refresh token itself, so only a row holding a different
// refresh token can be a successor; a row that changed in other fields but
// still holds the rejected refresh token is just as dead.
//
// This narrows the race but does not close it: when the winner's storage write
// has not landed by the time of the re-read, the rejection is still returned.
// Any read failure also returns nil, leaving the caller's original error.
func (r *upstreamTokenRefresher) rotatedElsewhere(
	ctx context.Context, sessionID string, expired *storage.UpstreamTokens,
) *storage.UpstreamTokens {
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), upstreamConflictReadTimeout)
	defer cancel()

	stored, err := r.storage.GetUpstreamTokens(readCtx, sessionID, expired.ProviderID)
	if err != nil {
		// ErrExpired and ErrNotFound are ordinary outcomes here: the row is
		// still the rejected one, or it is gone. Anything else is a storage
		// fault worth a diagnostic, though the caller's rejection still stands.
		if !errors.Is(err, storage.ErrExpired) && !errors.Is(err, storage.ErrNotFound) {
			slog.Debug("re-read after upstream refresh rejection failed; returning the rejection",
				"session_id", sessionID,
				"provider_id", expired.ProviderID,
				"error", err,
			)
		}
		return nil
	}
	if stored == nil || stored.RefreshToken == expired.RefreshToken || stored.IsExpired(time.Now()) {
		return nil
	}
	slog.Debug("upstream rejected a refresh token another process already rotated; using the stored row",
		"session_id", sessionID,
		"provider_id", expired.ProviderID,
	)
	return stored
}

// compareAndSwapWithRetry attempts CompareAndSwapUpstreamTokens up to
// upstreamStoreMaxAttempts times, waiting upstreamStoreRetryBackoff between
// attempts. Returns nil on first success. A storage.ErrConcurrentRefresh
// result is returned immediately without retrying: the comparison failed
// because expectedRefreshToken is now definitively stale, and retrying the
// identical compare-and-swap cannot change that outcome. For any other error,
// returns the last error after all attempts are exhausted; ctx-cancellation
// short-circuits between attempts and returns the last store error (not
// ctx.Err()).
func (r *upstreamTokenRefresher) compareAndSwapWithRetry(
	ctx context.Context,
	sessionID, providerID, expectedRefreshToken string,
	updated *storage.UpstreamTokens,
) error {
	var lastErr error
	for attempt := 1; attempt <= upstreamStoreMaxAttempts; attempt++ {
		casErr := r.storage.CompareAndSwapUpstreamTokens(ctx, sessionID, providerID, expectedRefreshToken, updated)
		if casErr == nil {
			return nil
		}
		if errors.Is(casErr, storage.ErrConcurrentRefresh) {
			return casErr
		}
		lastErr = casErr
		slog.Debug("failed to store refreshed upstream tokens",
			"session_id", sessionID,
			"provider_id", providerID,
			"attempt", attempt,
			"error", lastErr,
		)
		if attempt < upstreamStoreMaxAttempts {
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(upstreamStoreRetryBackoff):
			}
		}
	}
	return lastErr
}

// rowChanged reports whether the stored row was rewritten since the caller read
// it, i.e. another caller already refreshed it. Expiry is compared as well as
// the token values so a provider that re-issues the same access token string
// with a new expiry (and does not rotate the refresh token) still counts as a
// change, and the caller does not redeem again.
func rowChanged(callerRow, stored *storage.UpstreamTokens) bool {
	return callerRow.AccessToken != stored.AccessToken ||
		callerRow.RefreshToken != stored.RefreshToken ||
		callerRow.IDToken != stored.IDToken ||
		!callerRow.ExpiresAt.Equal(stored.ExpiresAt)
}
