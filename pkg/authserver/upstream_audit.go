// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"authelia.com/provider/oauth2"
	xoauth2 "golang.org/x/oauth2"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/authaudit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// Targets, keys and reasons of the upstream refresh and refresh guard events.
const (
	// targetTypeUpstreamSession is a token session's upstream tokens. Its id
	// is the token session id (tsid).
	targetTypeUpstreamSession = "upstream_session"
	// targetTypeGrant is an authorization grant. Its id is the OAuth2
	// provider's request id, which names the grant across its tokens.
	targetTypeGrant = "grant"

	// reasonInvalidGrant is an upstream refresh the IdP rejected.
	reasonInvalidGrant = "invalid_grant"
	// reasonUpstreamUnavailable is an upstream refresh that could not reach a
	// working IdP: a transport error, a 5xx answer, or an upstream whose
	// discovery has not succeeded yet.
	reasonUpstreamUnavailable = "upstream_unavailable"
	// reasonSubjectMismatch is a refresh whose ID token names a different
	// subject than the session's upstream identity.
	reasonSubjectMismatch = "subject_mismatch"
	// reasonIDTokenInvalid is a refresh whose ID token failed validation.
	reasonIDTokenInvalid = "id_token_invalid"
	// reasonIdentityResolutionFailed is a refresh whose ID token yielded no
	// subject to compare.
	reasonIdentityResolutionFailed = "identity_resolution_failed"
	// reasonUpstreamError is a refresh that failed in any other way, such as
	// a 4xx answer without an OAuth error code.
	reasonUpstreamError = "upstream_error"
	// reasonStorageError is an upstream refresh the IdP answered whose new
	// tokens could not be stored, leaving the session without usable tokens.
	reasonStorageError = "storage_error"
	// reasonUpstreamRefreshRejected is why the refresh guard revokes a grant
	// after the IdP's rejection of the upstream refresh was confirmed.
	reasonUpstreamRefreshRejected = "upstream_refresh_rejected"
	// reasonUpstreamCredentialUnusable is why the refresh guard revokes a
	// grant whose stored upstream credential can never be used again, though
	// the IdP rejected nothing: no access token is stored, or an expired one
	// has no refresh token.
	reasonUpstreamCredentialUnusable = "upstream_credential_unusable" //nolint:gosec // G101: an audit reason, not a credential.
)

// upstreamAudit writes the audit events of the upstream token refresher and
// the refresh guard. The zero value, with no auditor, writes nothing.
type upstreamAudit struct {
	auditor authaudit.Auditor
	// issuer is this server's issuer, the issuer of the user actors.
	issuer string
	// failures bounds the refresh failure events; see refreshFailureAudit.
	// When nil, every failure is written.
	failures *refreshFailureAudit
}

// refreshed writes the event of one upstream refresh of row, the token
// session sessionID's tokens (empty when the rows belong to the user, not to
// a session), that reached the IdP: outcome success when err is nil, which
// the refresher writes only once the session holds usable refreshed tokens,
// otherwise failure with the reason refreshFailureReason gives err. A failure
// of the same row for the same reason is written at most once per
// refreshFailureAuditWindow, and carries the number of failures suppressed
// since the last one written (see refreshFailureAudit). A row with no user
// writes nothing, since there is no actor to name.
func (a upstreamAudit) refreshed(ctx context.Context, sessionID string, row *storage.UpstreamTokens, err error) {
	event, ok := a.refreshEvent(sessionID, row)
	if !ok {
		return
	}
	if err != nil {
		event.Outcome, event.Reason = coreaudit.OutcomeFailure, refreshFailureReason(err)
		write, suppressed := a.failures.admit(sessionID, row.UserID, row.ProviderID, event.Reason)
		if !write {
			return
		}
		event.SuppressedRepeats = suppressed
	}
	a.record(ctx, event)
}

// refreshStoreFailed writes outcome error with reason storage_error for an
// upstream refresh of row, the token session sessionID's tokens, that the IdP
// answered but whose new tokens the server could not store, so the session
// holds no usable tokens. See refreshed.
func (a upstreamAudit) refreshStoreFailed(ctx context.Context, sessionID string, row *storage.UpstreamTokens) {
	event, ok := a.refreshEvent(sessionID, row)
	if !ok {
		return
	}
	event.Outcome, event.Reason = coreaudit.OutcomeError, reasonStorageError
	a.record(ctx, event)
}

// record writes event, which has no request: the refresh runs detached from
// the request that started it, and other callers may share it.
func (a upstreamAudit) record(ctx context.Context, event authaudit.Event) {
	a.auditor.Record(ctx, nil, event)
}

// refreshEvent returns the success event of an upstream refresh of row, the
// token session sessionID's tokens, and true, or false when nothing is
// written: there is no auditor, or row names no user to be the actor.
func (a upstreamAudit) refreshEvent(sessionID string, row *storage.UpstreamTokens) (authaudit.Event, bool) {
	if a.auditor == nil || row.UserID == "" {
		return authaudit.Event{}, false
	}
	return authaudit.Event{
		Type:    authaudit.EventTypeUpstreamTokenRefresh,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   authaudit.UserActor(row.UserID, a.issuer, row.ClientID),
		Target: coreaudit.Target{
			Type:  targetTypeUpstreamSession,
			ID:    sessionID,
			Extra: map[string]string{authaudit.KeyUpstreamProvider: row.ProviderID},
		},
	}, true
}

// revoked writes the event of the refresh guard revoking requester's grant
// for refused: the upstream credential of refused.provider, or of the whole
// session when it is empty, can no longer be used. The reason is
// upstream_refresh_rejected when the IdP's rejection of the refresh was
// confirmed, and upstream_credential_unusable when the stored rows alone show
// it (no access token, or an expired one with no refresh token), without the
// IdP rejecting anything. The outcome is success when the revocation
// succeeded, error when it failed.
func (a upstreamAudit) revoked(ctx context.Context, requester oauth2.AccessRequester, refused *refusal, ok bool) {
	if a.auditor == nil {
		return
	}
	sess := requester.GetSession()
	if sess == nil || sess.GetSubject() == "" {
		return
	}
	userID := sess.GetSubject()
	clientID := ""
	if client := requester.GetClient(); client != nil {
		clientID = client.GetID()
	}
	var extra map[string]string
	if refused.provider != "" {
		extra = map[string]string{authaudit.KeyUpstreamProvider: refused.provider}
	}
	reason := reasonUpstreamCredentialUnusable
	if refused.rejected {
		reason = reasonUpstreamRefreshRejected
	}
	event := authaudit.Event{
		Type:    authaudit.EventTypeGrantRevoke,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   authaudit.UserActor(userID, a.issuer, clientID),
		Target:  coreaudit.Target{Type: targetTypeGrant, ID: requester.GetID(), Extra: extra},
		Reason:  reason,
	}
	if !ok {
		event.Outcome = coreaudit.OutcomeError
	}
	// The guard runs inside the token request, which the OAuth2 provider
	// keeps on the context.
	req, _ := ctx.Value(oauth2.RequestContextKey).(*http.Request)
	a.auditor.Record(ctx, req, event)
}

// refreshFailureReason returns the reason of a failed upstream refresh err:
// invalid_grant when the IdP rejected the refresh token; upstream_unavailable
// only when no working IdP answered (a transport error, a 5xx, or an upstream
// still waiting for discovery); the IdP's own OAuth error code, such as
// invalid_client, when it sent one a reason can carry; subject_mismatch,
// id_token_invalid or identity_resolution_failed when the refreshed ID token
// failed the identity checks; and upstream_error otherwise. Nothing
// deterministic, such as a misconfigured client or a different user's ID
// token, is reported as an outage.
func refreshFailureReason(err error) string {
	var retrieveErr *xoauth2.RetrieveError
	var urlErr *url.Error
	switch {
	case errors.Is(err, upstream.ErrGrantRejected):
		return reasonInvalidGrant
	case errors.Is(err, upstream.ErrSubjectMismatch):
		return reasonSubjectMismatch
	case errors.Is(err, upstream.ErrIDTokenInvalid):
		return reasonIDTokenInvalid
	case errors.Is(err, upstream.ErrIdentityResolutionFailed):
		return reasonIdentityResolutionFailed
	case errors.Is(err, upstream.ErrUpstreamUnavailable):
		return reasonUpstreamUnavailable
	case errors.As(err, &retrieveErr):
		if retrieveErr.Response != nil && retrieveErr.Response.StatusCode >= http.StatusInternalServerError {
			return reasonUpstreamUnavailable
		}
		if coreaudit.IsValidReason(retrieveErr.ErrorCode) {
			return retrieveErr.ErrorCode
		}
		return reasonUpstreamError
	case errors.As(err, &urlErr), errors.Is(err, context.DeadlineExceeded):
		return reasonUpstreamUnavailable
	default:
		return reasonUpstreamError
	}
}
