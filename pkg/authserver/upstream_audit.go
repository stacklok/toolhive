// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"errors"
	"net/http"

	"authelia.com/provider/oauth2"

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
	// auditKeyUpstreamProvider names the upstream in a target's extra.
	auditKeyUpstreamProvider = "upstream_provider"

	// reasonInvalidGrant is an upstream refresh the IdP rejected.
	reasonInvalidGrant = "invalid_grant"
	// reasonUpstreamUnavailable is an upstream refresh that failed for any
	// other reason: the IdP could not be reached, or answered with an error
	// that may be transient.
	reasonUpstreamUnavailable = "upstream_unavailable"
	// reasonUpstreamRefreshRejected is why the refresh guard revokes a grant:
	// the session's upstream credential can no longer be used.
	reasonUpstreamRefreshRejected = "upstream_refresh_rejected"
)

// upstreamAudit writes the audit events of the upstream token refresher and
// the refresh guard. The zero value, with no auditor, writes nothing.
type upstreamAudit struct {
	auditor authaudit.Auditor
	// issuer is this server's issuer, the issuer of the user actors.
	issuer string
}

// refreshed writes the event of one upstream refresh of row, the token
// session sessionID's tokens (empty when the rows belong to the user, not to
// a session), that reached the IdP: outcome success when err is nil,
// otherwise failure with invalid_grant when the IdP rejected the refresh
// token and upstream_unavailable for any other error. A row with no user
// writes nothing, since there is no actor to name.
func (a upstreamAudit) refreshed(ctx context.Context, sessionID string, row *storage.UpstreamTokens, err error) {
	if a.auditor == nil || row.UserID == "" {
		return
	}
	event := authaudit.Event{
		Type:    authaudit.EventTypeUpstreamTokenRefresh,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   a.userActor(row.UserID, row.ClientID),
		Target: coreaudit.Target{
			Type:  targetTypeUpstreamSession,
			ID:    sessionID,
			Extra: map[string]string{auditKeyUpstreamProvider: row.ProviderID},
		},
	}
	if err != nil {
		event.Outcome, event.Reason = coreaudit.OutcomeFailure, reasonUpstreamUnavailable
		if errors.Is(err, upstream.ErrGrantRejected) {
			event.Reason = reasonInvalidGrant
		}
	}
	// The refresh runs detached from the request that started it, and other
	// callers may share it, so no request is its source.
	a.auditor.Record(ctx, nil, event)
}

// revoked writes the event of the refresh guard revoking requester's grant
// because the upstream credential of provider, or of the whole session when
// provider is empty, can no longer be used: outcome success when the
// revocation succeeded, error when it failed.
func (a upstreamAudit) revoked(ctx context.Context, requester oauth2.AccessRequester, provider string, ok bool) {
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
	if provider != "" {
		extra = map[string]string{auditKeyUpstreamProvider: provider}
	}
	event := authaudit.Event{
		Type:    authaudit.EventTypeGrantRevoke,
		Outcome: coreaudit.OutcomeSuccess,
		Actor:   a.userActor(userID, clientID),
		Target:  coreaudit.Target{Type: targetTypeGrant, ID: requester.GetID(), Extra: extra},
		Reason:  reasonUpstreamRefreshRejected,
	}
	if !ok {
		event.Outcome = coreaudit.OutcomeError
	}
	// The guard runs inside the token request, which the OAuth2 provider
	// keeps on the context.
	req, _ := ctx.Value(oauth2.RequestContextKey).(*http.Request)
	a.auditor.Record(ctx, req, event)
}

// userActor returns the actor of an event about the ToolHive user userID,
// issued by this server, acting through clientID when it is not empty.
func (a upstreamAudit) userActor(userID, clientID string) coreaudit.Actor {
	var opts []coreaudit.ActorOption
	if clientID != "" {
		opts = append(opts, coreaudit.WithActorClientID(clientID))
	}
	return coreaudit.NewUserActor(userID, a.issuer, opts...)
}
