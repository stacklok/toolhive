// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package auth provides authentication and authorization utilities.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/stacklok/toolhive-core/audit"
)

// PrincipalInfo contains the non-sensitive identity fields safe for external consumption.
// This is the canonical projection of Identity for webhook payloads, audit logs, and
// any context where credentials must not appear — not even in redacted form.
//
// Identity embeds this type, so fields are accessible directly on Identity
// (e.g., identity.Subject, identity.Email) while keeping the credential-free
// subset available as a first-class type for external APIs.
type PrincipalInfo struct {
	// Subject is the unique identifier for the principal (from 'sub' claim).
	// This is always required per OIDC Core 1.0 spec § 5.1.
	Subject string `json:"sub,omitempty"`

	// PlatformUserID is the platform's canonical user identifier.
	//
	// It defaults to the sub claim (see AdmissionPolicy.Identity). That default is
	// correct for standalone OSS use (where sub IS the canonical local User.ID)
	// and for AS-bearer paths under an enterprise directory binding (where the
	// AS-minted sub equals the directory user_id). It is INCORRECT for any
	// middleware that validates a JWT issued by a different IdP whose sub is not
	// the platform-canonical user identifier (e.g. a corporate IdP whose sub
	// rotates per-application). Such middleware MUST override PlatformUserID
	// (typically via a resolution call into a directory service) before calling
	// WithIdentity. On request-serving paths storage reads this value via
	// CanonicalUserFromContext (which falls back to this field when no dedicated
	// platform-user key is set); an unresolved PlatformUserID from a corporate-IdP
	// bearer will silently mis-key writes.
	//
	// Only AdmissionPolicy.Identity populates this field today. Other Identity
	// constructors in this repo (local.go, anonymous.go) intentionally leave it
	// unset for now: standalone OSS keys upstream-token storage on the session,
	// not PlatformUserID, so those paths have no canonical-user reader to
	// satisfy. Populating them is deferred until a storage layer that reads
	// PlatformUserID on those paths exists.
	PlatformUserID string `json:"platform_user_id,omitempty"`

	// Name is the human-readable name (from 'name' claim).
	Name string `json:"name,omitempty"`

	// Email is the email address (from 'email' claim, if available).
	Email string `json:"email,omitempty"`

	// Groups are the groups this identity belongs to.
	//
	// NOTE: This field is intentionally NOT populated by authentication middleware.
	// Authorization logic MUST extract groups from the Claims map, as group claim
	// names vary by provider (e.g., "groups", "roles", "cognito:groups").
	Groups []string `json:"groups,omitempty"`

	// Claims contains additional claims from the auth token.
	// This preserves all JWT claims for authorization policies.
	Claims map[string]any `json:"claims,omitempty"`

	// DelegationChain is the parsed RFC 8693 "act" claim: the ordered list of
	// parties that acted on behalf of this identity's subject (outermost/most
	// recent first). Nil when the token carries no act claim. The "delegation"
	// tag matches the audit-event wire key so webhook payloads and audit logs
	// share one spelling of the same structure.
	DelegationChain *audit.DelegationChain `json:"delegation,omitempty"`
}

// AdmissionRoute identifies how a request's token was admitted.
// AdmissionPolicy.Identity (which TokenValidator uses) classifies tokens from
// the embedded authorization server; an embedder sets AdmissionRouteDirect
// only through Identity.AdmitDirect. Consumers must compare for equality with
// a specific route, never with != AdmissionRouteUnspecified.
type AdmissionRoute string

const (
	// AdmissionRouteUnspecified is the zero value: an admitted token with no
	// classified route (neither interactive, delegated, nor direct).
	AdmissionRouteUnspecified AdmissionRoute = ""
	// AdmissionRouteInteractive is a token minted from an interactive login
	// session: it carries a token session ID, no delegated-access marker, no
	// act claim at all (whatever its value) and no no_upstream_session claim set
	// to true, and it was validated with a configured audience (so its "aud" was
	// checked).
	AdmissionRouteInteractive AdmissionRoute = "interactive"
	// AdmissionRouteDelegated is a token carrying the delegated-access marker set
	// to true and no usable tsid, validated with a configured audience (so its
	// "aud" was checked).
	AdmissionRouteDelegated AdmissionRoute = "delegated"
	// AdmissionRouteDirect marks an identity whose bearer token is a third-party
	// access token verified by an embedder. It is set only through
	// Identity.AdmitDirect, never by AdmissionPolicy.Identity or TokenValidator.
	// Consumers checking for a direct identity must use Identity.DirectProvider
	// rather than comparing AdmissionRoute == AdmissionRouteDirect, and consumers
	// switching on AdmissionRoute must fail closed if DirectProvider reports no
	// provider.
	AdmissionRouteDirect AdmissionRoute = "direct"
)

// Identity represents an authenticated user or service account.
// This is the primary type for representing authenticated principals throughout ToolHive.
//
// It embeds PrincipalInfo (the credential-free subset) and adds sensitive fields
// (Token, TokenType) and internal metadata that must never be externalized.
//
// # Field-completeness contract
//
// A non-nil *Identity is always COMPLETE: all credential fields that are relevant
// for its authentication path are populated by the constructor that created it.
// Anonymous and "no principal known" states are represented by nil, not by a
// struct with empty credential fields. Code that receives a non-nil *Identity is
// entitled to assume it is fully initialized for its session-binding semantics.
//
// In particular, do NOT construct &Identity{Subject: …} with Token and
// UpstreamTokens unset as a substitute for nil when no live bearer token is
// available (e.g. during session restore). Pass nil instead and let downstream
// consumers read the identity from the per-request context, where
// TokenValidator.Middleware places a fully-populated identity on every incoming
// request.
type Identity struct {
	PrincipalInfo

	// Token is the original authentication token (for pass-through scenarios).
	// This is redacted in String() and MarshalJSON() to prevent leakage.
	Token string

	// TokenType is the type of token (e.g., "Bearer", "JWT").
	TokenType string

	// Metadata stores additional identity information.
	Metadata map[string]string

	// SessionlessGrant is set by AdmissionPolicy.Identity (which TokenValidator
	// uses). It is true only when the JWT signature was verified with the
	// embedded authorization server's in-process key (KeySourceEmbedded; never an
	// introspection response or a key found only through the HTTP JWKS), the
	// policy is bound to the embedded authorization-server issuer and the token's
	// iss claim matches it, the policy has an audience and the aud claim matches
	// it, the token has no usable tsid (a non-empty string tsid in the raw
	// verified claims, not in Identity.Claims), and the token affirmatively proves
	// that it was minted by a session-less grant: a well-formed, untruncated act
	// chain whose current actor names a sub and whose every hop names an issuer or
	// a subject (an empty act object is not proof), or no_upstream_session set
	// to true.
	// Whoever loads upstream credentials into UpstreamTokens must clear it.
	// With a reader, AdmissionPolicy.LoadUpstreamTokens clears it for a
	// filled UpstreamTokens and for a token with a usable tsid, even when it skips
	// the load, and it is final when the function returns, whatever the error. A
	// caller that loads credentials another way must clear it when it fills
	// UpstreamTokens, and for a caller-built identity next to a tsid. It is
	// internal runtime provenance and is intentionally not included in
	// PrincipalInfo or MarshalJSON.
	SessionlessGrant bool

	// AdmissionRoute records how the token was admitted. AdmissionPolicy.Identity
	// (which TokenValidator uses) sets interactive or delegated only when the
	// policy is bound to the embedded authorization server, the token's iss and
	// aud claims match the policy, and the JWT was verified with the in-process
	// key (KeySourceEmbedded; TokenValidator needs WithKeyProvider for this). A
	// key found only through the HTTP JWKS fallback, or an introspection
	// response, gets no route. Both routes also require a configured audience.
	// Only AdmitDirect sets AdmissionRouteDirect, never AdmissionPolicy.Identity
	// or TokenValidator. This is internal provenance and is intentionally not
	// included in PrincipalInfo, SafeIdentity, or MarshalJSON. Consumers that
	// grant anything must compare for equality with a specific route, never with
	// != AdmissionRouteUnspecified.
	AdmissionRoute AdmissionRoute

	directProvider string

	// AdmittedAfterExpiry is the exp of a token that the verifier accepted
	// after it expired (TokenValidator does so through WithExpiredTokenAdmission;
	// an external verifier passes it in VerifiedToken); AdmissionPolicy.Identity
	// copies it here. It is zero for every other identity.
	// LoadUpstreamTokens skips the load for such an identity, and consumers must
	// not let it start anything new. It is internal provenance and is
	// intentionally not included in PrincipalInfo, SafeIdentity, or
	// MarshalJSON.
	AdmittedAfterExpiry time.Time

	// UpstreamTokens maps upstream provider names to their access tokens.
	// This is populated by the auth middleware when an embedded auth server
	// is active and the JWT contains a token session ID (tsid claim).
	// It never holds a direct identity's own-provider token; that stays in Token.
	// Redacted in MarshalJSON() to prevent token leakage.
	//
	// State semantics:
	//   - nil            — no upstream credentials were loaded for this identity.
	//                      Either the incoming JWT carried no tsid claim, the
	//                      token was accepted after it expired (see
	//                      AdmittedAfterExpiry), no upstream token reader was
	//                      configured, a bound non-interactive route got
	//                      ErrNoCanonicalUser from the reader (no session of the
	//                      embedded server), or the Identity came from a
	//                      constructor that has no upstream session at all:
	//                      local.go, anonymous.go, or middleware validating a JWT
	//                      from an IdP other than the embedded auth server (see
	//                      the PlatformUserID note above).
	//   - empty map      — never produced by LoadUpstreamTokens, which fails with a reauth error
	//                      when a tsid session holds no usable access token;
	//                      a consumer that meets one denies it like a session
	//                      lacking the pinned provider's credential.
	//   - populated map  — keys are upstream provider names; values are the
	//                      stored access token strings.
	//
	// A nil map therefore says only that no credential was loaded, never why.
	// Authorization code must use SessionlessGrant or the specific AdmissionRoute
	// rather than infer provenance from the map. AdmissionPolicy.Identity sets
	// interactive, delegated, or SessionlessGrant only for a signed
	// embedded-auth-server token, from the claims it carries; AdmitDirect sets
	// AdmissionRouteDirect. Whoever loads credentials into this map must clear
	// SessionlessGrant when it does. Identity never sets it for a token with a
	// usable tsid. With a reader, AdmissionPolicy.LoadUpstreamTokens clears it
	// for a filled map (and for a caller-built identity next to a usable tsid);
	// a caller that loads credentials another way must clear it when it fills
	// UpstreamTokens.
	//
	// MUST NOT be mutated after the Identity is placed in the publicly-reachable
	// request context. It MAY be mutated while the Identity is reachable only via
	// a load-scoped ctx, provided the loader does not share that ctx with
	// concurrent code. See TokenValidator.Middleware for the canonical pattern.
	UpstreamTokens map[string]string

	// UpstreamIDTokens maps upstream provider names to their ID tokens.
	// This is populated by the auth middleware when an embedded auth server
	// is active and the JWT contains a token session ID (tsid claim).
	// Each value is the rotated ID token when a refresh produced one
	// (OIDC Core 1.0 §12.2), otherwise the original JWT captured at the initial
	// OIDC login. It never holds a direct identity's own-provider token; that
	// access token stays in Token.
	//
	// An OIDC upstream verified that token when it was received. A `type: oauth2`
	// upstream stores whatever id_token its token response carried, unvalidated:
	// no signature, `iss`, `aud` or nonce check, and no comparison of its `sub`
	// with the subject resolved from userinfo (convertOAuth2Token in
	// pkg/authserver/upstream/oauth2.go). The Cedar authorizer takes its principal
	// from this token's `sub` when the provider's access token is opaque, so treat
	// an entry for such an upstream as no more trustworthy than that response.
	//
	// State semantics:
	//   - nil            — no tsid claim was present on the incoming JWT, or the
	//                      token was accepted after it expired (middleware did
	//                      not attempt to load credentials).
	//   - empty map      — tsid claim was valid but no providers had an
	//                      ID token stored for the session.
	//   - populated map  — keys are upstream provider names; values are the
	//                      stored ID token JWTs, which may be expired.
	//
	// Whether `exp` matters depends on what the caller does with the token. Nothing
	// in this package enforces it; the two current consumers use the token
	// differently and neither validates it locally:
	//
	//   - PRESENTING it as a credential — e.g. as the subject_token of an RFC 8693
	//     exchange (pkg/vmcp/auth/strategies) — is subject to expiry, because the
	//     party receiving it will reject an expired assertion. That consumer
	//     deliberately does not pre-check `exp` either: it lets the IdP reject the
	//     exchange and surfaces the resulting `invalid_grant`. So such a caller must
	//     either check `exp` first or be prepared to handle that failure.
	//   - READING identity claims out of it — as the Cedar authorizer does for the
	//     claims an upstream access token omits, profile and group alike, and for
	//     every claim, the principal included, when that access token is opaque —
	//     is not subject to expiry at all. The token is evidence that the upstream
	//     asserted something at login, and expiry says nothing about whether that
	//     assertion happened. Rejecting it once expired would flip an authorization
	//     decision mid-session, since sessions outlive ID tokens by days — and it
	//     would do so for every user at once, which is worse than the staleness it
	//     would avoid.
	//     Read the claims as facts the upstream asserted when it issued the token:
	//     a group revoked upstream keeps evaluating as granted until the stored ID
	//     token is replaced, which happens on a refresh that rotates it (see
	//     below). For a provider that never rotates it, that lasts as long as the
	//     session is kept alive, since each refresh renews the session.
	//
	// Either way the token is NOT re-validated for signature or freshness here, so
	// treat its claims as facts the upstream asserted when it issued the token
	// rather than current state.
	//
	// When populated by upstreamtoken.InProcessService (see NewInProcessService),
	// an expired ID token triggers a refresh even while the access token is still
	// valid, so a provider that rotates the ID token on refresh yields a currently
	// valid one here. It can still be expired when the provider omits id_token on
	// refresh (OIDC Core 1.0 §12.2) and the old one is carried forward, when that
	// refresh failed and the stored token was returned, or when the row has no
	// refresh token; a consumer that needs a fresh token must check `exp` itself.
	//
	// Redacted in MarshalJSON() to prevent token leakage.
	// MUST NOT be mutated after the Identity is placed in the request context.
	UpstreamIDTokens map[string]string
}

// AdmitDirect marks i as a direct identity after the embedder has verified its
// access token and before the identity is shared. It modifies i only on success.
func (i *Identity) AdmitDirect(provider string) error {
	switch {
	case i == nil:
		return errors.New("cannot admit a nil identity")
	case i.Token == "":
		return errors.New("identity has no token")
	case provider == "":
		return errors.New("direct admission requires a provider")
	case i.AdmissionRoute != AdmissionRouteUnspecified:
		return errors.New("identity already has an admission route")
	case i.SessionlessGrant:
		return errors.New("cannot admit a sessionless grant directly")
	}
	if _, exists := i.UpstreamTokens[provider]; exists {
		return errors.New("direct provider already has an upstream access token entry")
	}
	if _, exists := i.UpstreamIDTokens[provider]; exists {
		return errors.New("direct provider already has an upstream ID token entry")
	}
	i.AdmissionRoute = AdmissionRouteDirect
	i.directProvider = provider
	return nil
}

// DirectProvider returns the provider recorded by AdmitDirect, if the identity
// is on the direct route and has an admitted provider.
func (i *Identity) DirectProvider() (string, bool) {
	if i != nil && i.AdmissionRoute == AdmissionRouteDirect && i.directProvider != "" {
		return i.directProvider, true
	}
	return "", false
}

// String returns a string representation of the Identity with sensitive fields redacted.
// This prevents accidental token leakage when the Identity is logged or printed.
func (i *Identity) String() string {
	if i == nil {
		return "<nil>"
	}

	return fmt.Sprintf("Identity{Subject:%q}", i.Subject)
}

// MarshalJSON implements json.Marshaler to redact sensitive fields during JSON serialization.
// This prevents accidental token leakage in structured logs, API responses, or audit logs.
func (i *Identity) MarshalJSON() ([]byte, error) {
	if i == nil {
		return []byte("null"), nil
	}

	// Create a safe representation with lowercase field names and redacted token
	type SafeIdentity struct {
		Subject          string                 `json:"subject"`
		PlatformUserID   string                 `json:"platformUserId,omitempty"`
		Name             string                 `json:"name"`
		Email            string                 `json:"email"`
		Groups           []string               `json:"groups"`
		Claims           map[string]any         `json:"claims"`
		DelegationChain  *audit.DelegationChain `json:"delegation,omitempty"`
		Token            string                 `json:"token"`
		TokenType        string                 `json:"tokenType"`
		Metadata         map[string]string      `json:"metadata"`
		UpstreamTokens   map[string]string      `json:"upstreamTokens,omitempty"`
		UpstreamIDTokens map[string]string      `json:"upstreamIDTokens,omitempty"`
	}

	const redacted = "REDACTED"

	token := i.Token
	if token != "" {
		token = redacted
	}

	// Strip internal claims (tsid, delegated-access marker) from the copy.
	// filterInternalClaims never mutates i.Claims.
	claims := func() map[string]any {
		if i.Claims == nil {
			return nil
		}
		return filterInternalClaims(jwt.MapClaims(i.Claims))
	}()

	// Redact upstream tokens: preserve keys, replace non-empty values
	var redactedUpstreamTokens map[string]string
	// Guard with len() > 0 (not != nil) so that both nil and empty maps
	// produce a nil redactedUpstreamTokens, which omitempty then omits.
	if len(i.UpstreamTokens) > 0 {
		redactedUpstreamTokens = make(map[string]string, len(i.UpstreamTokens))
		for k, v := range i.UpstreamTokens {
			if v != "" {
				redactedUpstreamTokens[k] = redacted
			} else {
				redactedUpstreamTokens[k] = ""
			}
		}
	}

	// Redact upstream ID tokens with the same pattern as access tokens.
	var redactedUpstreamIDTokens map[string]string
	if len(i.UpstreamIDTokens) > 0 {
		redactedUpstreamIDTokens = make(map[string]string, len(i.UpstreamIDTokens))
		for k, v := range i.UpstreamIDTokens {
			if v != "" {
				redactedUpstreamIDTokens[k] = redacted
			} else {
				redactedUpstreamIDTokens[k] = ""
			}
		}
	}

	return json.Marshal(&SafeIdentity{
		Subject:          i.Subject,
		PlatformUserID:   i.PlatformUserID,
		Name:             i.Name,
		Email:            i.Email,
		Groups:           i.Groups,
		Claims:           claims,
		DelegationChain:  i.DelegationChain,
		Token:            token,
		TokenType:        i.TokenType,
		Metadata:         i.Metadata,
		UpstreamTokens:   redactedUpstreamTokens,
		UpstreamIDTokens: redactedUpstreamIDTokens,
	})
}

// GetPrincipalInfo returns a copy of the credential-free PrincipalInfo suitable
// for external consumption (webhook payloads, audit logs, etc.).
// Token, TokenType, and Metadata are structurally excluded.
func (i *Identity) GetPrincipalInfo() *PrincipalInfo {
	if i == nil {
		return nil
	}

	pi := i.PrincipalInfo
	return &pi
}
