// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"sync"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/x/errorsx"

	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// redeemer is the shared tail of JWT-bearer and ID-JAG redemption. It is not a
// fosite handler. It deliberately does not embed issuanceDeps: embedding would
// put the unfiltered trusted issuer list and allowed audiences one field away
// from both handlers at request time.
type redeemer struct {
	consumer storage.AssertionJWTConsumer
	config   *oauth2.Config
	helper   *hoauth2.HandleHelper

	// detailsWarned records the (key, reason) pairs whose
	// authorization_details refusal was already logged at Warn. The key is
	// the assertion issuer, except for the ID-JAG grant's parameter refusal,
	// which runs before the assertion is validated and is keyed by the
	// authenticated client. Issuer keys come only from validated assertions
	// of enabled issuers, so they are bounded by the trusted issuers times
	// the fixed reasons; client keys add at most one entry per registered
	// client and parameter reason.
	detailsWarned sync.Map
}

// firstRefusalLevel returns Warn the first time a refusal with reason is
// logged for key, and Debug after that. It bounds the Warn volume of a
// refusal a caller can repeat at request rate: the plain grant needs no
// client authentication, any client can register itself when dynamic client
// registration is open, and neither grant consumes a refused assertion, so
// one assertion can be resent until it expires. The reasons logged under a
// client key never appear under an issuer key, so the two kinds of key
// cannot collide.
func (r *redeemer) firstRefusalLevel(key, reason string) slog.Level {
	if _, seen := r.detailsWarned.LoadOrStore([2]string{key, reason}, struct{}{}); seen {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

// redemption is what a handler's front half decided about a validated
// assertion.
type redemption struct {
	claims   *ValidatedClaims
	resource string
	// subject is the subject of the issued token: <iss>#<sub> for a namespaced
	// redemption, the local user ID for a resolved one.
	subject       string
	replayPurpose string
	replayKey     string
	// carryAct copies the assertion's act claim into the issued token.
	carryAct bool
	// resolvedUser is the local user a resolve issuer's subject resolved to,
	// empty for a namespaced redemption. Grant hooks see it as
	// Redemption.ResolvedUser.
	resolvedUser string
	// delegatedAccess is set only for a resolved redemption from a resolve
	// issuer. The session builder stamps the delegated-access marker and the
	// lifetime step caps the lifetime.
	delegatedAccess bool
	// syntheticClientID, when set, replaces the request's client with a
	// synthetic one of that ID, and is the client_id the issued token carries.
	// When empty the request's own client is kept and its ID is the token's
	// client_id.
	syntheticClientID string
	// clientLifespan, when non-zero, replaces the server's access-token
	// lifespan as the lifetime step's base. Only ID-JAG redemption sets it,
	// from the redeeming client's configured lifespan; plain JWT-bearer has no
	// authenticated client and leaves it zero. IDJAGIssuanceFactory refuses a
	// negative value; one that got here anyway would issue an expired token,
	// not fall back to the server lifespan.
	clientLifespan time.Duration
	// authorizationDetails holds the granted entries of the ID-JAG's
	// authorization_details claim, nil when it carried none. The issued token
	// carries them and the response echoes them.
	authorizationDetails json.RawMessage
	// scopes are granted on the issued token. Only WAG redemption sets them;
	// nil grants none, as for plain JWT-bearer and ID-JAG redemptions.
	scopes []string
	// lifetimeCap, when non-zero, bounds the issued token's lifetime in place
	// of the assertion's exp. Only WAG redemption sets it. This is a deliberate
	// deviation from draft-carleton-workload-authz-grant section 5 and RFC 7521
	// section 4.1, which say the token SHOULD NOT outlive the assertion by a
	// significant period: some WAG issuers sign assertions valid for well under
	// a minute (one signs them for 45 seconds or less) and expect a token that
	// lasts across an agent's tool calls, so the token lives for the shorter of
	// the base lifespan and the cap, not until the assertion's exp. Expired
	// assertions are still refused and the replay entry still expires at the
	// assertion's exp.
	lifetimeCap time.Duration
}

// delegatedAccessMarkerCap is the longest lifetime of a token that carries the
// delegated-access marker.
const delegatedAccessMarkerCap = 5 * time.Minute

// wagAccessTokenLifetime is the longest lifetime of a token issued for a WAG.
// It matches delegatedAccessMarkerCap and the 300 s expires_in WAG issuers
// expect; it stays a fixed value until an operator asks for a setting.
const wagAccessTokenLifetime = 5 * time.Minute

// newRedeemer builds the redeemer from validated dependencies. Callers run
// deps.validate first, so it cannot fail.
func newRedeemer(deps issuanceDeps) *redeemer {
	return &redeemer{
		consumer: deps.consumer,
		config:   deps.config,
		helper: &hoauth2.HandleHelper{
			AccessTokenStrategy: deps.strategy,
			AccessTokenStorage:  deps.tokenStorage,
			Config:              deps.config,
		},
	}
}

// complete finishes a redemption whose front half accepted the assertion: it
// consumes the assertion, bounds the token lifetime, and installs the session
// and granted audience on req.
func (r *redeemer) complete(ctx context.Context, req oauth2.AccessRequester, d redemption) error {
	// Consume before issuing. This intentionally fails closed: if issuance fails
	// after this point, the assertion remains consumed rather than becoming
	// replayable.
	if err := r.consumeAssertion(ctx, d.replayPurpose, d.claims.Issuer, d.replayKey, d.claims.Expiry); err != nil {
		return err
	}
	expiresAt, err := r.assertionBoundedExpiry(ctx, d)
	if err != nil {
		return err
	}
	clientID := d.syntheticClientID
	if clientID != "" {
		// Callers set syntheticClientID for a grant that skips client
		// authentication (CanSkipClientAuth), where the provider never populates the
		// request's client. Attach a synthetic one so every storage backend's
		// marshal path (which calls GetClient unconditionally) has a real,
		// non-nil client to serialize.
		accessRequest, ok := req.(*oauth2.AccessRequest)
		if !ok {
			return errorsx.WithStack(oauth2.ErrServerError.WithHint("The JWT-bearer grant requires a *oauth2.AccessRequest."))
		}
		// Always replace any resolved caller client. The provider accepts a supplied
		// public client_id without a secret; retaining it could renew a DCR client
		// registration TTL after a clientless grant succeeds. Record the client
		// the provider authenticated first, so the token endpoint's audit can
		// still name it. Only a confidential client proved its identity (the
		// provider verified its secret or client assertion); a public client
		// was merely looked up by the id the caller supplied, so record none.
		authenticatedID := ""
		if c := accessRequest.Client; c != nil && !c.IsPublic() {
			authenticatedID = c.GetID()
		}
		server.RecordReplacedClient(ctx, authenticatedID)
		accessRequest.Client = storage.NewSyntheticClient(clientID)
	} else {
		clientID = req.GetClient().GetID()
	}
	req.GrantAudience(d.resource)
	for _, scope := range d.scopes {
		req.GrantScope(scope)
	}
	req.SetSession(newRedemptionSession(d, clientID, expiresAt))
	return nil
}

// populate issues an access token bounded by the session expiry complete set.
// Each handler gates on its own CanHandleTokenEndpointRequest before calling
// it.
func (r *redeemer) populate(ctx context.Context, req oauth2.AccessRequester, resp oauth2.AccessResponder) error {
	if err := issueBoundedAccessToken(ctx, r.helper, r.config.GetAccessTokenLifespan(ctx), req, resp,
		func() error { return invalidAssertion("The JWT bearer assertion has expired.") }); err != nil {
		return err
	}
	echoRedemptionDetails(req, resp)
	return nil
}

// consumeAssertion marks an assertion's replay key used, mapping consumer
// errors onto the grant's wire errors. Shared by both JWT-bearer handlers;
// purpose keeps their replay namespaces separate.
func (r *redeemer) consumeAssertion(
	ctx context.Context, purpose, issuer, replayKey string, expiry time.Time,
) error {
	if err := r.consumer.ConsumeAssertionJWT(ctx, purpose, issuer, replayKey, expiry); err != nil {
		if errors.Is(err, oauth2.ErrJTIKnown) {
			return invalidAssertion("The JWT bearer assertion has already been used.")
		}
		// A non-ErrJTIKnown failure here is a storage/operational problem (e.g. a
		// replay-store outage), not evidence the caller sent a bad assertion —
		// it must not be indistinguishable from a genuine invalid_grant.
		return errorsx.WithStack(oauth2.ErrServerError.WithHint("The JWT bearer assertion could not be consumed.").
			WithWrap(err).WithDebug(err.Error()))
	}
	return nil
}

// assertionBoundedExpiry returns the issued token's expiry, and refuses an
// already-expired assertion. The base is the redeeming client's own lifespan
// when it has one, else the configured access-token lifespan. The expiry is the
// earliest of now plus the base and the assertion's own exp, so the token does
// not outlive its assertion. When d.lifetimeCap is set (WAG redemptions only),
// now plus the cap takes the place of the assertion's exp. For a token
// that carries the delegated-access marker, the expiry is also capped at now
// plus delegatedAccessMarkerCap. Every bound is taken from one reading of the
// clock and the assertion's exp is used as is, so a token bounded by it does not
// outlive it, not even by the time between this call and building the session.
func (r *redeemer) assertionBoundedExpiry(ctx context.Context, d redemption) (time.Time, error) {
	now := time.Now().UTC()
	if !d.claims.Expiry.After(now) {
		return time.Time{}, invalidAssertion("The JWT bearer assertion has expired.")
	}
	base := d.clientLifespan
	if base == 0 {
		base = r.config.GetAccessTokenLifespan(ctx)
	}
	expiresAt := now.Add(base)
	if d.lifetimeCap > 0 {
		if capped := now.Add(d.lifetimeCap); capped.Before(expiresAt) {
			expiresAt = capped
		}
	} else if d.claims.Expiry.Before(expiresAt) {
		expiresAt = d.claims.Expiry.UTC()
	}
	// Last, so the cap wins over every earlier bound.
	if d.delegatedAccess {
		if capped := now.Add(delegatedAccessMarkerCap); capped.Before(expiresAt) {
			expiresAt = capped
		}
	}
	return expiresAt, nil
}

// issuedAct returns the act claim for the issued token. For a marked token the
// outer iss is this server, so an act without an iss would be read as acted by
// this server's issuer; actor.Effective reads it as the assertion's issuer, so
// that issuer is written into a copy. The assertion's claims are not changed.
// An explicit iss, nested actors and other redemptions are left as they are.
func issuedAct(act any, d redemption) any {
	m, ok := act.(map[string]any)
	if !ok || !d.delegatedAccess {
		return act
	}
	if _, present := m["iss"]; present {
		return act
	}
	filled := maps.Clone(m)
	filled["iss"] = d.claims.Issuer
	return filled
}

// newRedemptionSession builds the bounded access-token session for a
// redeemed assertion. The caller supplies the subject in d and the resolved
// client ID.
func newRedemptionSession(d redemption, clientID string, expiresAt time.Time) *session.Session {
	issuedSession := session.New(d.subject, "", clientID, session.UserClaims{})
	// This grant links to no upstream IdP login, so the issued token can never
	// carry an upstream credential. Say so in the token rather than leaving a
	// resource server to infer it from the absence of a tsid claim, which is
	// also how an unenriched or foreign-issued identity looks. See
	// claimnames.NoUpstreamSessionKey.
	issuedSession.JWTClaims.Extra[claimnames.NoUpstreamSessionKey] = true
	// Only when carryAct is set, carry the assertion's actor chain (RFC 8693
	// §4.1 "act", the requesting agent's identity) into the issued token, so a
	// resource server or auditor can still tell WHICH agent acted for the
	// subject after redemption. Copied as is, except for the iss fill in
	// issuedAct: act is defined as a nested-JSON claim and
	// buildValidatedClaims left it untouched in Extra.
	if d.carryAct {
		if act, ok := d.claims.Extra["act"]; ok {
			issuedSession.JWTClaims.Extra["act"] = issuedAct(act, d)
		}
	}
	// Mark the token as issued under delegated access.
	if d.delegatedAccess {
		issuedSession.JWTClaims.Extra[claimnames.DelegatedAccessKey] = true
	}
	setRedemptionDetails(issuedSession, d.authorizationDetails)
	issuedSession.SetExpiresAt(oauth2.AccessToken, expiresAt)
	return issuedSession
}
