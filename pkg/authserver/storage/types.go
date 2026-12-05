// Copyright 2025 Stacklok, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package storage provides storage interfaces and implementations for the
// OAuth authorization server.
package storage

//go:generate mockgen -destination=mocks/mock_storage.go -package=mocks -source=types.go Storage,PendingAuthorizationStorage,DeviceCodeStorage,PendingDeviceLoginStorage,PendingDeviceConfirmationStorage,RememberedConsentStorage,AssertionJWTConsumer,ClientRegistry,UpstreamTokenStorage,UpstreamTokenRefresher,UserStorage,ProviderIdentitySwapper,ExchangeGrantStorage

//go:generate mockgen -destination=mocks/mock_dcr_store.go -package=mocks github.com/stacklok/toolhive/pkg/authserver/storage DCRCredentialStore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/pkce"

	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	authsession "github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrstore"
	"github.com/stacklok/toolhive/pkg/storageerr"
)

// Sentinel errors for storage operations.
// Use errors.Is() to check for these error types.
var (
	// ErrNotFound is returned when an item is not found in storage.
	ErrNotFound = storageerr.ErrNotFound

	// ErrExpired is returned when an item exists but has expired.
	ErrExpired = errors.New("storage: item expired")

	// ErrRevoked is returned when an item exists but has been revoked, such as
	// an exchange grant revoked through RFC 7009. Live reports it ahead of
	// ErrExpired when both apply.
	ErrRevoked = errors.New("storage: item revoked")

	// ErrParentNotLive is returned by LiveExchangeGrant when a child grant's
	// parent is missing, revoked or expired.
	ErrParentNotLive = errors.New("storage: parent grant not live")

	// ErrAlreadyExists is returned when attempting to create an item that already exists.
	ErrAlreadyExists = errors.New("storage: item already exists")

	// ErrInvalidBinding is returned when token binding validation fails
	// (e.g., subject or client ID mismatch).
	ErrInvalidBinding = errors.New("storage: token binding validation failed")

	// ErrIssuerMismatch is returned when a stored upstream token row was issued
	// by a different issuer/authority than the upstream provider currently
	// configured under that ProviderID.
	ErrIssuerMismatch = errors.New("storage: upstream token issuer mismatch")

	// ErrNoCanonicalUser is returned by user-keyed upstream token storage when
	// the context carries no canonical user (see identity.CanonicalUserFromContext).
	// The storage never falls back to another key: without a user there is no
	// row to address.
	ErrNoCanonicalUser = errors.New("storage: no canonical user in context")

	// ErrClientCapacity is returned by RegisterClient when the number of live
	// clients counted against the DCR cap has reached it. Nothing is written.
	// The returned error is a *ClientCapacityError, which matches this
	// sentinel under errors.Is and carries the Retry-After hint.
	ErrClientCapacity = errors.New("storage: client capacity reached")

	// ErrReservedClientID is returned when a caller attempts to register a
	// real client whose ID collides with SyntheticClientIDPrefix.
	ErrReservedClientID = errors.New("storage: client id uses reserved synthetic prefix")

	// ErrUserNotProvisioned is returned by a UserStorage.CreateUser implementation
	// that deliberately refuses to auto-provision an upstream identity (e.g. a
	// deployment where user accounts are only created out-of-band, such as via
	// SCIM). It signals the authorization callback to deny the login with
	// fosite.ErrAccessDenied instead of treating the refusal as an internal
	// server error.
	ErrUserNotProvisioned = errors.New("storage: user not provisioned")

	// ErrConcurrentRefresh is returned by
	// UpstreamTokenStorage.CompareAndSwapUpstreamTokens when the currently
	// stored refresh token no longer equals the caller's expected value.
	// This covers two distinct situations: another writer (a concurrent
	// refresh in this process or another replica sharing the same storage)
	// already moved the row past it, or the row no longer exists at all
	// (deleted by logout, evicted by TTL, or never created). The caller's own
	// redemption is stale either way and must not be written; callers that
	// need to tell the two situations apart must re-read the row afterward
	// (ErrNotFound means there was no race to lose — see
	// CompareAndSwapUpstreamTokens for the full coordination contract).
	ErrConcurrentRefresh = errors.New("storage: upstream token row changed concurrently")

	// ErrDCRCredentialsChanged is returned by
	// DCRCredentialStore.UpdateDCRCredentialsIfUnchanged when the stored row
	// no longer equals the caller's expected value: another writer replaced it
	// after the caller read it. Nothing is written. A row that is absent
	// altogether is reported as ErrNotFound instead.
	ErrDCRCredentialsChanged = dcrstore.ErrDCRCredentialsChanged

	// ErrInvalidState is returned when an operation requires an item to be in a
	// particular lifecycle state (e.g. a pending device request) but it is not.
	ErrInvalidState = errors.New("storage: item is not in the required state")

	// ErrProviderIdentityChanged is returned by
	// ProviderIdentitySwapper.CompareAndSwapProviderIdentity when the currently
	// stored row's (UserID, Issuer, SubjectClaim) no longer equals the caller's
	// expected value. Nothing is written.
	ErrProviderIdentityChanged = errors.New("storage: provider identity row changed concurrently")
)

// notFoundRFC6749Error preserves the storage and Fosite not-found identities.
func notFoundRFC6749Error(hint string) *fosite.RFC6749Error {
	return fosite.ErrNotFound.WithHint(hint).WithWrap(ErrNotFound)
}

// recentRotationWindow is how long after a refresh token is rotated that
// presenting it is still answered as "not found" instead of as reuse. A
// parallel refresh that read the token just before the winner rotated it
// lands in this window, and must not revoke the grant.
const recentRotationWindow = 5 * time.Second

// revokedGrantTTL is how long the marker for a revoked grant lives. A refresh
// token row never lives longer than the longest refresh token lifespan the
// server accepts (server.MaxRefreshTokenLifespan, 30 days). The marker is
// written when reuse is detected and can precede a refresh token stored just
// after it, so it carries one extra hour. Markers are tiny and written only
// when reuse is detected, so the generous lifetime costs little.
const revokedGrantTTL = server.MaxRefreshTokenLifespan + time.Hour

// DefaultPendingAuthorizationTTL is the default TTL for pending authorization requests.
const DefaultPendingAuthorizationTTL = 10 * time.Minute

// DefaultDeviceRequestTTL bounds how long a device authorization request
// stays valid before the client must restart the flow, matching RFC 8628's
// recommended default expiry.
const DefaultDeviceRequestTTL = 10 * time.Minute

// UpstreamTokens represents tokens obtained from an upstream Identity Provider.
// These tokens are stored with binding fields for security validation and
// ProviderID for multi-IDP support.
type UpstreamTokens struct {
	// ProviderID identifies which upstream provider issued these tokens.
	// This is the logical provider name matching UpstreamConfig.Name,
	// used as the storage key for multi-upstream token lookups.
	ProviderID string

	// Issuer identifies the upstream authority that issued these tokens
	// (the configured OIDC issuer URL, or the token endpoint URL for pure
	// OAuth 2.0 providers). Empty on legacy rows written before this field
	// was recorded; treated as compatible until stamped on first match.
	Issuer string

	// Token values from the upstream IDP
	AccessToken  string //nolint:gosec // G117: field legitimately holds sensitive data
	RefreshToken string //nolint:gosec // G117: field legitimately holds sensitive data
	IDToken      string
	// ExpiresAt is when the access token expires. Zero value means the provider
	// did not assert an expiry; callers must treat it as non-expiring.
	ExpiresAt time.Time
	// SessionExpiresAt is the Fosite session expiry time. The callback handler
	// sets it from RefreshTokenLifespan on every initial write; the refresher
	// carries it forward unchanged on each subsequent refresh, and defensively
	// re-anchors it on legacy rows where both ExpiresAt and SessionExpiresAt
	// are zero. Storage backends use it as a fallback storage lifetime when
	// ExpiresAt is zero (non-expiring upstream token), bounding the row to the
	// Fosite session. Set unconditionally — including for tokens with their own
	// ExpiresAt — so the refresh path is safe even if the upstream provider stops
	// asserting expires_in on a later rotation.
	SessionExpiresAt time.Time

	// Security binding fields - validated on lookup to prevent cross-session attacks

	// UserID is the internal ToolHive user ID (references User.ID).
	// This is NOT the upstream provider's subject - it's our stable internal identifier.
	// In multi-IDP scenarios, the same UserID may have tokens from multiple providers.
	UserID string

	// UpstreamSubject is the resolved subject of the upstream IDP's ID token:
	// the "sub" claim by default, or the provider's configured SubjectClaim
	// (e.g. Entra's "oid"). This enables validation that tokens match the
	// expected upstream identity and supports audit logging of which upstream
	// identity was used.
	UpstreamSubject string

	// ClientID is the OAuth client that initiated the authorization.
	// With session-keyed storage, tokens should only be accessible to the
	// same client that obtained them. Under UserKeyedUpstreamStorage every
	// client of a user shares one row per provider; ClientID records the
	// client that last wrote it, and reads do not check it.
	ClientID string
}

// UpstreamIssuerMatches reports whether a stored upstream token's issuer is
// compatible with configuredIssuer. Empty storedIssuer denotes a legacy row
// written before issuer binding existed (stamp-on-first-match compatibility),
// and empty configuredIssuer denotes a caller or mock without a configured
// issuer identifier. When both are non-empty, they must match exactly.
func UpstreamIssuerMatches(storedIssuer, configuredIssuer string) bool {
	if storedIssuer == "" || configuredIssuer == "" {
		return true
	}
	return storedIssuer == configuredIssuer
}

// IsExpired returns true if the access token has expired.
// Returns true for nil receivers (treating nil tokens as expired).
// Zero ExpiresAt means the provider did not assert an expiry; returns false.
// The now parameter allows for deterministic testing.
//
// This method is intended for storage eviction decisions only — it checks exact
// expiry with no preemptive buffer. For "should I refresh before using?" decisions,
// use upstream.Tokens.IsExpiredAt which includes a preemptive buffer window.
func (t *UpstreamTokens) IsExpired(now time.Time) bool {
	if t == nil {
		return true
	}
	return !t.ExpiresAt.IsZero() && now.After(t.ExpiresAt)
}

// DCRKey is retained as a compatibility alias for the canonical DCR key.
//
// Deprecated: Use dcrkey.Key directly.
type DCRKey = dcrkey.Key

// ScopesHash forwards to the canonical OAuth-side implementation for
// compatibility with existing storage callers.
//
// Deprecated: Use dcrkey.ScopesHash directly.
func ScopesHash(scopes []string) string {
	return dcrkey.ScopesHash(scopes)
}

// validateDCRCredentialsForStore applies the shared dcrstore.Validate gate and
// reports a rejection as a fosite invalid_request error carrying the same hint
// text as before the rules moved. Every DCRCredentialStore backend calls it, so
// the validation set cannot drift across implementations.
func validateDCRCredentialsForStore(creds *DCRCredentials) error {
	err := dcrstore.Validate(creds)
	var ve *dcrstore.ValidationError
	if errors.As(err, &ve) {
		return fosite.ErrInvalidRequest.WithHint(ve.Hint)
	}
	return err
}

// validateDCRCompareAndSet enforces the input contract of
// DCRCredentialStore.UpdateDCRCredentialsIfUnchanged on top of
// validateDCRCredentialsForStore: expected must be present and must address
// the same row as creds, so a caller cannot gate a write to one key on the
// contents of another.
func validateDCRCompareAndSet(creds, expected *DCRCredentials) error {
	if err := validateDCRCredentialsForStore(creds); err != nil {
		return err
	}
	if expected == nil {
		return fosite.ErrInvalidRequest.WithHint("expected dcr credentials cannot be nil")
	}
	if expected.Key != creds.Key {
		return fosite.ErrInvalidRequest.WithHint("expected dcr credentials key must match creds key")
	}
	return nil
}

// DCRCredentials is the compatibility name for the neutral persisted record.
type DCRCredentials = dcrstore.Credentials

// DCRCredentialStore is the compatibility name for the neutral persistence contract.
type DCRCredentialStore = dcrstore.Store

// User represents a user account in the authorization server.
// A user can have multiple linked provider identities.
// The User.ID is used as the "sub" claim in JWTs issued by ToolHive,
// providing a stable identity across multiple upstream identity providers.
type User struct {
	// ID is the internal, stable user identifier (UUID format).
	// This value is used as the "sub" claim in ToolHive-issued JWTs.
	ID string

	// CreatedAt is when the user account was created.
	CreatedAt time.Time

	// UpdatedAt is when the user account was last modified.
	UpdatedAt time.Time
}

// ProviderIdentity links a user to an upstream identity provider.
// Multiple identities can be linked to a single user for account linking,
// enabling users to authenticate via different providers (e.g., Google and GitHub)
// while maintaining a single ToolHive identity.
type ProviderIdentity struct {
	// UserID is the internal user ID this identity belongs to.
	UserID string

	// ProviderID identifies the upstream provider (e.g., "google", "github").
	ProviderID string

	// ProviderSubject is the subject identifier from the upstream provider.
	ProviderSubject string

	// Issuer identifies the upstream authority that produced ProviderSubject:
	// the OIDC issuer URL for OIDC upstreams, or
	// oauth2:<mode>:sha256:<hex of host[:non-default port]> for plain OAuth 2.0
	// upstreams (no endpoint URL is stored). Empty on legacy unstamped rows.
	Issuer string

	// SubjectClaim names the claim or extraction rule that produced
	// ProviderSubject (e.g., "sub", "oid", or an OAuth 2.0 extractor rule).
	// Empty on legacy unstamped rows.
	SubjectClaim string

	// LinkedAt is when this identity was linked to the user.
	LinkedAt time.Time

	// LastUsedAt is when this identity was last used to authenticate.
	LastUsedAt time.Time
}

// IsUnstamped reports whether p was persisted without issuer or subject-claim
// binding (both fields empty). A half-stamped row returns false so callers fail
// closed rather than treating partial data as legacy unstamped state.
func (p *ProviderIdentity) IsUnstamped() bool {
	return p != nil && p.Issuer == "" && p.SubjectClaim == ""
}

// MatchesBinding reports whether p carries the exact non-empty issuer and
// subject claim. Unstamped and half-stamped rows return false; callers that
// accept legacy unstamped rows check IsUnstamped separately.
func (p *ProviderIdentity) MatchesBinding(issuer, subjectClaim string) bool {
	return p != nil && issuer != "" && subjectClaim != "" &&
		p.Issuer == issuer && p.SubjectClaim == subjectClaim
}

// validateProviderIdentity validates the shared input invariants for
// CreateProviderIdentity. Both Issuer and SubjectClaim may be empty (legacy /
// unbound callers), or both non-empty; half-stamped rows are rejected.
func validateProviderIdentity(identity *ProviderIdentity) error {
	if identity == nil {
		return fosite.ErrInvalidRequest.WithHint("identity cannot be nil")
	}
	if identity.UserID == "" {
		return fosite.ErrInvalidRequest.WithHint("user ID cannot be empty")
	}
	if identity.ProviderID == "" {
		return fosite.ErrInvalidRequest.WithHint("provider ID cannot be empty")
	}
	if identity.ProviderSubject == "" {
		return fosite.ErrInvalidRequest.WithHint("provider subject cannot be empty")
	}
	if (identity.Issuer == "") != (identity.SubjectClaim == "") {
		return fosite.ErrInvalidRequest.WithHint("issuer and subject claim must both be set or both be empty")
	}
	return nil
}

// validateProviderIdentityCAS enforces the input contract of
// ProviderIdentitySwapper.CompareAndSwapProviderIdentity.
func validateProviderIdentityCAS(expected, replacement *ProviderIdentity) error {
	if expected == nil {
		return fosite.ErrInvalidRequest.WithHint("expected identity cannot be nil")
	}
	if expected.UserID == "" {
		return fosite.ErrInvalidRequest.WithHint("expected user ID cannot be empty")
	}
	if expected.ProviderID == "" {
		return fosite.ErrInvalidRequest.WithHint("expected provider ID cannot be empty")
	}
	if expected.ProviderSubject == "" {
		return fosite.ErrInvalidRequest.WithHint("expected provider subject cannot be empty")
	}
	if err := validateProviderIdentity(replacement); err != nil {
		return err
	}
	if expected.ProviderID != replacement.ProviderID || expected.ProviderSubject != replacement.ProviderSubject {
		return fosite.ErrInvalidRequest.WithHint("expected and replacement provider identities must share the same key")
	}
	if replacement.Issuer == "" || replacement.SubjectClaim == "" {
		return fosite.ErrInvalidRequest.WithHint("replacement identity must set both issuer and subject claim")
	}
	return nil
}

// Consent stages for a pending client authorization. Empty is a legacy record
// and must never grant consent.
const (
	ConsentStageAwaiting = "awaiting"
	ConsentStageApproved = "approved"
)

// ConsentSession binds a browser to a previously verified first-upstream identity.
// JSON names match existing Redis rows written without tags.
type ConsentSession struct {
	UserID          string    `json:"UserID"`
	ProviderID      string    `json:"ProviderID"`
	ProviderSubject string    `json:"ProviderSubject"`
	ExpiresAt       time.Time `json:"ExpiresAt"`
}

// ClientApproval is the exact request envelope approved by a user for a client.
// JSON names match existing Redis rows written without tags.
type ClientApproval struct {
	RedirectURI string    `json:"RedirectURI"`
	Scopes      []string  `json:"Scopes"`
	Resource    string    `json:"Resource"`
	ExpiresAt   time.Time `json:"ExpiresAt"`
}

const (
	// ConsentSessionTTL is the fixed lifetime of a remembered browser session.
	ConsentSessionTTL = 7 * 24 * time.Hour
	// ClientApprovalTTL is the fixed lifetime of a remembered client approval.
	ClientApprovalTTL = 30 * 24 * time.Hour
)

// RememberedConsentStorage is an optional browser-session and client-approval capability.
// Callers supply a digest of the session secret; raw cookie values must never be stored.
// Reads return ErrNotFound for absent rows and ErrExpired for expired rows.
type RememberedConsentStorage interface {
	StoreConsentSession(ctx context.Context, digest string, session *ConsentSession) error
	GetConsentSession(ctx context.Context, digest string) (*ConsentSession, error)
	DeleteConsentSession(ctx context.Context, digest string) error
	StoreClientApproval(ctx context.Context, userID, clientID string, approval *ClientApproval) error
	GetClientApproval(ctx context.Context, userID, clientID string) (*ClientApproval, error)
}

// ConnectTarget names the upstream provider a connect authorization connects.
// It is a struct, not a bare string, so the record can carry more about the
// target without a shape change.
type ConnectTarget struct {
	// Provider is the configured name of the upstream to connect.
	Provider string
}

// PendingAuthorization tracks a client's authorization request while they
// authenticate with the upstream IDP.
type PendingAuthorization struct {
	// ClientID is the ID of the OAuth client making the authorization request.
	ClientID string

	// RedirectURI is the client's callback URL where we'll redirect after authentication.
	RedirectURI string

	// State is the client's original state parameter for CSRF protection.
	State string

	// PKCEChallenge is the client's PKCE code challenge.
	PKCEChallenge string

	// PKCEMethod is the PKCE challenge method (must be "S256").
	PKCEMethod string

	// Scopes are the OAuth scopes requested by the client.
	Scopes []string

	// Resource is the single audience selected at authorization, either explicitly
	// by the client or from the sole configured allowed audience.
	Resource string

	// ConsentStage is empty on legacy records, awaiting before approval, and
	// approved only after a browser-bound consent POST.
	ConsentStage string

	// RememberConsent is set only by a browser-bound approval on an HTTPS endpoint.
	RememberConsent bool
	// FirstProviderSubject is the non-synthetic first upstream's verified subject.
	FirstProviderSubject string

	// Expected identity and originating session for a remembered, page-skipping flow.
	ExpectedUserID          string
	ExpectedProviderSubject string
	ConsentSessionDigest    string

	// InternalState is our randomly generated state for correlating upstream callback.
	InternalState string

	// UpstreamPKCEVerifier is the PKCE code_verifier for the upstream IDP authorization.
	// This is generated when redirecting to the upstream IDP and used when exchanging
	// the authorization code. See RFC 7636.
	UpstreamPKCEVerifier string

	// UpstreamNonce is the OIDC nonce parameter sent to the upstream IDP for ID Token
	// replay protection. This is validated against the nonce claim in the returned
	// ID Token. See OIDC Core Section 3.1.2.1.
	UpstreamNonce string

	// BrowserBindingHash is the base64url SHA-256 of the browser-binding cookie
	// value that /oauth/authorize set on the user agent when it created this
	// record (or that the previous chain leg set when it created the next one).
	// /oauth/callback only completes the leg when the calling browser presents a
	// cookie whose hash matches, which binds the upstream callback to the browser
	// that started the flow (RFC 6749 Section 10.12). Only the hash is stored so
	// that storage never holds the raw secret. The callback rejects a loaded
	// record with an empty hash (a row written before this field existed).
	BrowserBindingHash string

	// UpstreamProviderName identifies the upstream provider being authenticated in this
	// authorization chain leg. Used in multi-upstream scenarios to route the callback
	// to the correct provider.
	UpstreamProviderName string

	// SessionID is the TSID for session accumulation across authorization chain legs.
	// In multi-upstream scenarios, the same session accumulates tokens from multiple
	// providers across successive authorization legs.
	SessionID string

	// ResolvedUserID is the internal user ID resolved from the FIRST upstream in
	// the chain (upstreams[0]), which establishes the session identity.
	// Empty on the first leg; populated after the first callback for subsequent legs.
	//
	// "First" here is deliberately not called "primary": Cedar's
	// ConfigOptions.PrimaryUpstreamProvider names the upstream whose claims drive
	// authorization, which defaults to this one but can be pinned to a later leg.
	// The two only coincide by default. ResolvedUserName and ResolvedUserEmail
	// below are mirrored into the issued access token, so a pinned deployment that
	// falls back to request-token claims evaluates THIS upstream's profile claims,
	// not the pinned provider's. See docs/authz.md, "What the fallback claims
	// actually are".
	ResolvedUserID string

	// ResolvedUserName is the user display name from the first upstream in the chain.
	// Empty on the first leg; populated after the first callback for subsequent legs.
	ResolvedUserName string

	// ResolvedUserEmail is the user email from the first upstream in the chain.
	// Empty on the first leg; populated after the first callback for subsequent legs.
	ResolvedUserEmail string

	// VerifiedUpstream is the verified identity of the first upstream OIDC login. It
	// is set only from that login, never replaced by later legs, and zero for
	// OAuth2-only or synthetic identities, and not recorded at new logins when SubjectIdentifierAudiences is empty.
	VerifiedUpstream authsession.UpstreamSubject

	// SingleLeg scopes this authorization to exactly one upstream. When true, the
	// callback issues the authorization code as soon as this leg completes instead
	// of consulting nextMissingUpstream to continue the chain. This lets a caller
	// connect a single specific provider without other configured-but-tokenless
	// upstreams hijacking the flow into a full chain walk. Defaults to false, which
	// preserves the multi-upstream chaining behavior.
	//
	// Only the first upstream creates users. A SingleLeg authorization against a
	// later upstream without ResolvedUserID is resolved by lookup: it succeeds when
	// that upstream's identity is already linked to a user, and is refused with
	// access_denied, creating nothing, when it is not. Callers that connect a
	// downstream provider for a signed-in user should set ResolvedUserID.
	SingleLeg bool

	// Connect marks an authorization started by the connect entry point
	// (GET /oauth/connect) instead of by an OAuth client. It is set on both legs
	// of a connect started by that entry point. A connect record has no
	// ClientID, RedirectURI or consent stage. Nil for every other authorization,
	// including records written before the field existed.
	Connect *ConnectTarget

	// ChainUpstreams is the ordered, effective set of upstream provider names this
	// authorization must walk, always led by the required first upstream. It is
	// computed once when the first leg resolves — narrowed by the optional upstream
	// filter when one is configured — and carried forward across subsequent legs so
	// the filter is not re-run per leg. Empty on the first leg's inbound pending;
	// populated on every subsequent leg. A subsequent leg that arrives with this
	// unset (e.g. a pending written before this field existed) is rejected rather
	// than recomputed, so the filter is never re-run against a later leg's context.
	ChainUpstreams []string

	// SkippedUpstreams names the non-first legs of ChainUpstreams that failed earlier
	// in this walk and were skipped because the authorization server is configured
	// with NonFatalSecondaryLegs. The walk does not prompt for them again, even
	// though they still have no satisfying token. It is always a subset of
	// ChainUpstreams that never contains the first upstream; a pending that breaks
	// that rule is rejected as stale or tampered. Empty when no leg was skipped,
	// including every pending written before this field existed.
	SkippedUpstreams []string

	// CreatedAt is when the pending authorization was created. It must be set on
	// the first leg and preserved across subsequent legs; storage expires the
	// request at CreatedAt + DefaultPendingAuthorizationTTL.
	CreatedAt time.Time
}

// PendingAuthorizationStorage provides storage operations for pending authorization requests.
// These track the state of in-flight authorization requests while users authenticate
// with the upstream IDP, correlating the upstream callback with the original client request.
type PendingAuthorizationStorage interface {
	// StorePendingAuthorization stores a pending authorization request.
	// The state is used to correlate the upstream IDP callback.
	StorePendingAuthorization(ctx context.Context, state string, pending *PendingAuthorization) error

	// LoadPendingAuthorization retrieves a pending authorization by internal state.
	// Returns ErrNotFound if the state does not exist.
	// Returns ErrExpired if the pending authorization has expired.
	LoadPendingAuthorization(ctx context.Context, state string) (*PendingAuthorization, error)

	// DeletePendingAuthorization removes a pending authorization.
	// Returns ErrNotFound if the state does not exist.
	DeletePendingAuthorization(ctx context.Context, state string) error
}

// DeviceRequestStatus is the lifecycle state of an RFC 8628 device authorization request.
type DeviceRequestStatus string

const (
	// DeviceRequestStatusPending is the initial state: the user has not yet
	// completed (or denied) verification at the verification URI.
	DeviceRequestStatusPending DeviceRequestStatus = "pending"

	// DeviceRequestStatusAuthorized means the user approved the request at
	// the verification page; the resolved identity fields are populated.
	DeviceRequestStatusAuthorized DeviceRequestStatus = "authorized"

	// DeviceRequestStatusDenied means the user explicitly denied the request
	// at the verification page.
	DeviceRequestStatusDenied DeviceRequestStatus = "denied"
)

// DeviceRequest represents one in-flight RFC 8628 device authorization grant.
type DeviceRequest struct {
	// DeviceCode is the opaque, high-entropy value the polling client holds.
	// Never logged (secret-shaped, like an authorization code).
	DeviceCode string

	// UserCode is the short, human-typeable code the user enters at the
	// verification URI. Also secret-shaped: it is the only thing binding a
	// human's browser session to this device_code, so treat it like a code.
	UserCode string

	ClientID string
	Scopes   []string
	Audience []string
	Status   DeviceRequestStatus

	// Interval is the minimum seconds between polls the client must honor
	// (RFC 8628 §3.2/§3.5). Storage does not enforce it directly; callers
	// use LastPolledAt + Interval to decide slow_down.
	Interval time.Duration

	// LastPolledAt is zero until the first poll.
	LastPolledAt time.Time

	// Populated only once Status == DeviceRequestStatusAuthorized, mirroring
	// the Resolved* fields on PendingAuthorization:
	ResolvedUserID    string
	ResolvedUserName  string
	ResolvedUserEmail string
	VerifiedUpstream  authsession.UpstreamSubject // zero when SubjectIdentifierAudiences is empty
	SessionID         string

	CreatedAt time.Time
}

// DeviceAuthorization is the identity MarkDeviceRequestAuthorized attaches to a
// pending device request. Field-for-field it mirrors the Resolved*, SessionID
// and VerifiedUpstream fields it populates on DeviceRequest.
type DeviceAuthorization struct {
	UserID           string
	UserName         string
	UserEmail        string
	SessionID        string
	VerifiedUpstream authsession.UpstreamSubject
}

// DeviceCodeStorage provides storage operations for RFC 8628 device
// authorization requests. A request is created pending at the device
// authorization endpoint, looked up by user_code at the verification page
// and transitioned to authorized/denied there, and polled/consumed by
// device_code at the token endpoint.
type DeviceCodeStorage interface {
	// StoreDeviceRequest stores a new pending device request, indexed by both
	// DeviceCode and UserCode. Returns fosite.ErrInvalidRequest if DeviceCode
	// or UserCode is empty, or Status is not DeviceRequestStatusPending.
	// Returns ErrAlreadyExists if a request already exists under the same
	// UserCode (the caller must regenerate the user_code and retry) or the
	// same DeviceCode.
	StoreDeviceRequest(ctx context.Context, device *DeviceRequest) error

	// LoadDeviceRequestByDeviceCode retrieves a device request by its
	// device_code. Returns ErrNotFound if it does not exist, ErrExpired if
	// its TTL has elapsed.
	LoadDeviceRequestByDeviceCode(ctx context.Context, deviceCode string) (*DeviceRequest, error)

	// LoadDeviceRequestByUserCode retrieves a device request by its
	// user_code, for the verification page. Same not-found/expired semantics.
	LoadDeviceRequestByUserCode(ctx context.Context, userCode string) (*DeviceRequest, error)

	// MarkDeviceRequestAuthorized transitions a pending device request to
	// authorized, attaching the resolved identity. Returns ErrNotFound if
	// deviceCode does not exist, ErrExpired if its TTL has elapsed, and
	// ErrInvalidState if the request's Status is not currently
	// DeviceRequestStatusPending (already authorized or denied) — this call
	// is not idempotent, so a stale verification-page resubmission can never
	// clobber a request the token endpoint already consumed.
	MarkDeviceRequestAuthorized(ctx context.Context, deviceCode string, auth DeviceAuthorization) error

	// MarkDeviceRequestDenied transitions a pending device request to
	// denied. Same ErrNotFound/ErrExpired/ErrInvalidState semantics as
	// MarkDeviceRequestAuthorized.
	MarkDeviceRequestDenied(ctx context.Context, deviceCode string) error

	// UpdateDeviceRequestLastPolledAt records the time of the most recent
	// poll, so the (future) token-endpoint grant handler can enforce the
	// minimum polling Interval (RFC 8628 §3.5 slow_down). Same
	// ErrNotFound/ErrExpired semantics; does not require Status ==
	// pending (a client may poll after authorization races the response).
	UpdateDeviceRequestLastPolledAt(ctx context.Context, deviceCode string, polledAt time.Time) error

	// DeleteDeviceRequest removes a device request, e.g. once its token has
	// been issued so the device_code cannot be redeemed twice. Returns
	// ErrNotFound if it does not already exist.
	DeleteDeviceRequest(ctx context.Context, deviceCode string) error
}

// DefaultDeviceLoginTTL bounds how long a device-flow verification-page login
// attempt (PendingDeviceLogin) or post-login confirmation (
// PendingDeviceConfirmation) may remain unresolved before it is treated as
// expired. A human completing an upstream login and then confirming/denying
// a device should take at most a few minutes; this mirrors
// DefaultDeviceRequestTTL's window.
const DefaultDeviceLoginTTL = 10 * time.Minute

// PendingDeviceLogin correlates a device-flow verification-page login
// attempt with its upstream IDP callback, the same role PendingAuthorization
// plays for the OAuth client authorization_code flow -- but scoped to the
// verification page, which has no client_id/redirect_uri of its own.
type PendingDeviceLogin struct {
	// DeviceCode identifies the DeviceRequest this login attempt is for.
	DeviceCode string

	// UserCode is carried alongside DeviceCode so the callback handler can
	// re-look-up (and re-validate the pending/unexpired state of) the
	// DeviceRequest without a second index lookup by DeviceCode.
	UserCode string

	// UpstreamPKCEVerifier is the PKCE code_verifier for the upstream IDP
	// authorization. See RFC 7636.
	UpstreamPKCEVerifier string

	// UpstreamNonce is the OIDC nonce for ID token replay protection.
	UpstreamNonce string

	// BrowserBindingHash binds this login to the browser that submitted the
	// user_code, exactly as PendingAuthorization.BrowserBindingHash binds an
	// OAuth-client authorization: the verification page's redirect to the
	// upstream sets a cookie whose hash is stored here, and the callback
	// completes the login only for a browser presenting a matching cookie.
	BrowserBindingHash string

	// UpstreamProviderName is the configured upstream this login was sent
	// to; the callback re-validates against it (IDP mix-up defense), mirroring
	// PendingAuthorization.UpstreamProviderName.
	UpstreamProviderName string

	// CreatedAt is when the pending login was created.
	CreatedAt time.Time
}

// PendingDeviceLoginStorage provides storage operations for in-flight
// device-flow verification-page logins: created when a user submits a
// user_code and is redirected to the upstream IDP, and consumed exactly once
// when that IDP redirects back to the device callback endpoint.
type PendingDeviceLoginStorage interface {
	// StorePendingDeviceLogin stores a pending device login. state is used to
	// correlate the upstream IDP callback, exactly as
	// PendingAuthorizationStorage.StorePendingAuthorization uses it for the
	// client authorization_code flow.
	StorePendingDeviceLogin(ctx context.Context, state string, pending *PendingDeviceLogin) error

	// LoadPendingDeviceLogin retrieves a pending device login by state.
	// Returns ErrNotFound if the state does not exist, ErrExpired if
	// DefaultDeviceLoginTTL has elapsed.
	LoadPendingDeviceLogin(ctx context.Context, state string) (*PendingDeviceLogin, error)

	// DeletePendingDeviceLogin removes a pending device login. Returns
	// ErrNotFound if the state does not exist.
	DeletePendingDeviceLogin(ctx context.Context, state string) error
}

// PendingDeviceConfirmation holds a resolved upstream identity awaiting the
// user's explicit Approve/Deny decision at the device verification page.
//
// The resolved identity is deliberately kept server-side, addressed only by
// an opaque, unguessable token handed to the browser as a hidden form field --
// never as editable request data. A confirm-page design that instead echoed
// ResolvedUserID/Name/Email back as editable hidden fields would let a user
// tamper with them client-side and have a device authorized under a spoofed
// identity; keying the server-side record by an opaque token closes that.
type PendingDeviceConfirmation struct {
	// DeviceCode and UserCode identify the DeviceRequest awaiting decision.
	DeviceCode string
	UserCode   string

	// Resolved* mirror the fields MarkDeviceRequestAuthorized ultimately
	// persists onto the DeviceRequest -- see DeviceCodeStorage's doc comment.
	ResolvedUserID    string
	ResolvedUserName  string
	ResolvedUserEmail string
	VerifiedUpstream  authsession.UpstreamSubject

	// UpstreamTokens carries the tokens already exchanged with the upstream
	// IDP, ready to persist under the final session id once one exists.
	// Device-flow sessions have no session id until
	// MarkDeviceRequestAuthorized mints one at confirm time -- unlike the
	// OAuth-client authorization_code flow, where the session id is minted
	// up front and CallbackHandler can call StoreUpstreamTokens directly --
	// so the tokens must be carried here and written by
	// DeviceVerificationConfirmHandler once that id exists. ProviderID,
	// AccessToken, RefreshToken, IDToken, ExpiresAt, UpstreamSubject, and
	// ClientID are populated at exchange time; UserID and SessionExpiresAt
	// are left zero and filled in at confirm time.
	UpstreamTokens *UpstreamTokens

	// Synthetic mirrors the upstream identity's Synthetic flag: true when
	// the upstream has no userinfo/identity config and its subject was
	// synthesized rather than resolved from a real claim. Confirm-time
	// refresh-token carry-forward uses this to skip its account-linking
	// guard, which can never match a rotating synthetic subject.
	Synthetic bool

	// CreatedAt is when the pending confirmation was created.
	CreatedAt time.Time
}

// PendingDeviceConfirmationStorage provides storage operations for resolved
// device-flow logins awaiting an explicit Approve/Deny decision at the
// verification page. See PendingDeviceConfirmation's doc comment for why the
// resolved identity is addressed by an opaque token rather than round-tripped
// through the browser as editable form data.
type PendingDeviceConfirmationStorage interface {
	// StorePendingDeviceConfirmation stores a pending confirmation, keyed by
	// a fresh, unguessable token minted by the caller (e.g. rand.Text()).
	StorePendingDeviceConfirmation(ctx context.Context, token string, pending *PendingDeviceConfirmation) error

	// LoadPendingDeviceConfirmation retrieves a pending confirmation by
	// token. Returns ErrNotFound if the token does not exist, ErrExpired if
	// DefaultDeviceLoginTTL has elapsed.
	LoadPendingDeviceConfirmation(ctx context.Context, token string) (*PendingDeviceConfirmation, error)

	// DeletePendingDeviceConfirmation removes a pending confirmation.
	// Returns ErrNotFound if the token does not exist.
	DeletePendingDeviceConfirmation(ctx context.Context, token string) error
}

// AssertionJWTConsumer atomically records a validated assertion JWT as consumed.
//
// Implementations must treat (purpose, issuer, jti) as the replay key, retain it
// until exp, and return fosite.ErrJTIKnown when that key is already unexpired.
// Purpose keeps distinct assertion profiles separate, while issuer binds a JTI to
// its JWT issuer. This intentionally stays separate from Storage so only
// assertion-grant composition needs replay-consumption access.
type AssertionJWTConsumer interface {
	ConsumeAssertionJWT(ctx context.Context, purpose, issuer, jti string, exp time.Time) error
}

// ExchangeGrantMarkerMargin is how long past the subject token's exp the replay
// marker of an exchange grant stays live. The self-issued validator accepts a
// token at now == exp, and CreateExchangeGrant runs after the handler's own
// latency, so a marker that ended exactly at exp could let a token pass
// validation just before exp and be replayed just after. The marker is live
// while !now.After(SourceExpiresAt + margin). Every backend uses this value.
const ExchangeGrantMarkerMargin = time.Minute

// ExchangeGrant is the server-side record behind a refresh token issued through
// RFC 8693 token exchange. The client holds only the opaque token; the record is
// found by the token's HMAC signature. A grant either allows exchange for
// ID-JAGs (id-jag) or for child refresh tokens (refresh_token), fixed at issuance.
type ExchangeGrant struct {
	// Signature is the refresh token's HMAC signature. It is also the internal
	// grant ID. It is never exposed to clients.
	Signature string

	// ParentSignature is the Signature of the grant this one was derived from.
	// It is empty for a top-level grant. Depth is 1: a grant with a
	// ParentSignature cannot be a parent.
	ParentSignature string

	// ClientID is the ID of the OAuth client the grant was issued to.
	ClientID string

	// Subject is the subject (sub) of the user the grant acts for.
	Subject string

	// SubjectIdentifier is the sub_id JSON of the subject, recorded when present.
	SubjectIdentifier string

	// UpstreamSubject is the JSON of the subject token's
	// https://toolhive.dev/upstream_subject claim (iss, claim, value), recorded
	// when present.
	UpstreamSubject string

	// SourceIssuer is the iss of the subject access token. With SourceJTI it forms
	// the replay key. Empty for child grants.
	SourceIssuer string

	// SourceJTI is the jti of the subject access token that authorized issuance.
	// It is empty for child grants, which have no subject access token.
	SourceJTI string

	// SourceExpiresAt is the exp of the subject access token. The SourceJTI replay
	// marker is kept at least until this time.
	SourceExpiresAt time.Time

	// IssuableTokenTypes holds exactly one token type URN: the ID-JAG URN or the
	// refresh-token URN. The store does not check this shape; the handler does.
	IssuableTokenTypes []string

	ExpiresAt time.Time
	CreatedAt time.Time

	// RevokedAt is zero while the grant is not revoked.
	RevokedAt time.Time
}

// Live reports whether the grant can still be used at now. It returns ErrRevoked
// if the grant has been revoked, and ErrExpired if now is after ExpiresAt. The
// revocation check comes first, so a grant that is both revoked and expired
// reports ErrRevoked. A zero ExpiresAt counts as expired, which is the opposite
// of UpstreamTokens.IsExpired, where zero means no expiry. A grant with
// now == ExpiresAt is still live. Live checks only this record. A caller deciding
// whether a child grant can be used must call LiveExchangeGrant instead, which
// also checks the parent.
func (g *ExchangeGrant) Live(now time.Time) error {
	if !g.RevokedAt.IsZero() {
		return ErrRevoked
	}
	if now.After(g.ExpiresAt) {
		return ErrExpired
	}
	return nil
}

// LiveExchangeGrant returns the grant with the given signature if it and, for a
// child, its parent are both live at now. It is the one check a caller must use
// to decide whether a grant can be used; GetExchangeGrant and
// ExchangeGrant.Live look at a single record.
//
// The child is checked first. A child past its ExpiresAt reports ErrExpired even
// if it is also revoked; otherwise a revoked child reports ErrRevoked. A child
// whose parent is missing (ErrNotFound), revoked or expired reports
// ErrParentNotLive. Store errors other than ErrNotFound for the parent are
// returned unchanged, and so is any error from fetching the child.
//
// When the child record exists but is not live, the grant is returned together
// with the error so the caller can check the grant's owner before it says why
// the grant is dead. The grant is nil when the fetch itself fails.
func LiveExchangeGrant(
	ctx context.Context, s ExchangeGrantStorage, signature string, now time.Time,
) (*ExchangeGrant, error) {
	grant, err := s.GetExchangeGrant(ctx, signature)
	if err != nil {
		return nil, err
	}
	// Live reports a revoked grant first; expiry is checked before it so that an
	// expired grant is expired whatever its revocation.
	if now.After(grant.ExpiresAt) {
		return grant, ErrExpired
	}
	if err := grant.Live(now); err != nil {
		return grant, err
	}
	if grant.ParentSignature == "" {
		return grant, nil
	}
	parent, err := s.GetExchangeGrant(ctx, grant.ParentSignature)
	switch {
	case errors.Is(err, ErrNotFound):
		return grant, ErrParentNotLive
	case err != nil:
		return grant, err
	case parent.Live(now) != nil:
		return grant, ErrParentNotLive
	}
	return grant, nil
}

// validateExchangeGrantShape checks the parts of a grant that every backend
// must refuse before writing: it must be non-nil, have a Signature and an
// ExpiresAt, and be either a top-level grant (no ParentSignature, SourceIssuer
// and SourceJTI both set, and a SourceExpiresAt) or a child (a ParentSignature
// other than its own Signature, and no SourceIssuer or SourceJTI).
func validateExchangeGrantShape(g *ExchangeGrant) error {
	if g == nil {
		return errors.New("exchange grant is nil")
	}
	if g.Signature == "" {
		return errors.New("exchange grant signature is empty")
	}
	if g.ExpiresAt.IsZero() {
		return errors.New("exchange grant needs ExpiresAt")
	}
	if (g.SourceJTI == "") != (g.SourceIssuer == "") {
		return errors.New("exchange grant must set both SourceIssuer and SourceJTI or neither")
	}
	if (g.ParentSignature != "") == (g.SourceJTI != "") {
		return errors.New("exchange grant must set exactly one of ParentSignature or SourceIssuer and SourceJTI")
	}
	if g.ParentSignature == g.Signature {
		return errors.New("exchange grant cannot be its own parent")
	}
	if g.SourceJTI != "" && g.SourceExpiresAt.IsZero() {
		return errors.New("exchange grant with a SourceJTI needs SourceExpiresAt")
	}
	return nil
}

// validateExchangeGrantRevokeTime refuses a zero revocation time.
func validateExchangeGrantRevokeTime(now time.Time) error {
	if now.IsZero() {
		return errors.New("revoke time must not be zero")
	}
	return nil
}

// ExchangeGrantStorage stores the grant records behind refresh tokens issued
// through token exchange. It is an optional capability, like DeviceCodeStorage.
// Callers discover it with storage.Unwrap(stor).(ExchangeGrantStorage) at
// construction time. ToolHive's own decorators implement Unwrap and do not
// forward this interface, so the lookup must go through Unwrap. A decorator
// that does not implement Unwrap (for example an embedder's encrypting
// decorator, which must not expose its backend) hides the capability unless
// it forwards the three methods itself; it should forward them, since grant
// records carry no token value for it to transform.
//
// Records are kept until ExpiresAt. Time decisions belong to the caller. To
// decide whether a grant can be used, call LiveExchangeGrant, which also checks
// the parent; applying ExchangeGrant.Live(now) to one record is not enough.
// Backend expiry is only garbage collection.
type ExchangeGrantStorage interface {
	// CreateExchangeGrant stores g. The write is atomic: the record and, when
	// g.SourceJTI is set, its replay marker are both written, or neither is.
	// The replay marker is keyed by (g.SourceIssuer, g.SourceJTI) and is live
	// while now is not after g.SourceExpiresAt + ExchangeGrantMarkerMargin.
	// A top-level grant has no ParentSignature and sets SourceIssuer, SourceJTI
	// and SourceExpiresAt. A child sets ParentSignature and leaves SourceIssuer
	// and SourceJTI empty. ExpiresAt must be set and not already past by the
	// store clock. Any other shape is an error and writes nothing.
	//
	// It returns fosite.ErrJTIKnown if (g.SourceIssuer, g.SourceJTI) was already
	// recorded, and ErrAlreadyExists if a grant with g.Signature already exists.
	// A call refused for its shape, ErrJTIKnown or ErrAlreadyExists writes
	// nothing. After any other error a networked backend may or may not have
	// written, so callers must not treat an error as proof of absence. The replay
	// marker is what makes a retry safe: a second create for the same jti is
	// refused. Other failures are returned as-is.
	//
	// A create after the ExpiresAt of an existing grant with the same signature
	// may succeed or return ErrAlreadyExists, depending on when the backend
	// evicts the old record. Signatures are HMACs of random tokens, so callers
	// never rely on either outcome.
	CreateExchangeGrant(ctx context.Context, g *ExchangeGrant) error

	// GetExchangeGrant returns the grant with the given signature. Revoked grants
	// are returned with RevokedAt set. It returns ErrNotFound if no record exists
	// or the record is past ExpiresAt. Callers still apply Live to what is
	// returned, since eviction can lag, and Live decides. This checks only the one
	// record. A caller deciding whether a child grant can be used must call
	// LiveExchangeGrant, which also checks the parent.
	GetExchangeGrant(ctx context.Context, signature string) (*ExchangeGrant, error)

	// RevokeExchangeGrant sets RevokedAt to now on the grant with the given
	// signature. It is idempotent: revoking a grant that is already revoked
	// succeeds and keeps the original RevokedAt. now must not be zero. It
	// returns ErrNotFound if no record exists or the record is past ExpiresAt.
	// It does not touch child grants. A child is dead once its
	// parent is missing or not live, and callers check that on every use.
	RevokeExchangeGrant(ctx context.Context, signature string, now time.Time) error
}

// SyntheticClientIDPrefix marks a client ID minted by NewSyntheticClient. A
// grant that skips client authentication (fosite's CanSkipClientAuth) has no
// real registered fosite.Client to attach to its request, but every storage
// backend's marshal/unmarshal path calls request.GetClient() unconditionally
// — so the request still needs a non-nil one. A synthetic client ID encodes
// everything needed to reconstruct that client, so unmarshaling never has to
// look it up in the client registry (it was never registered there).
const SyntheticClientIDPrefix = "synthetic:"

// NewSyntheticClient returns a public fosite.Client identified only by id,
// for a clientless grant to attach to its fosite.AccessRequester so no
// storage backend ever has to marshal a nil client. id should carry the
// SyntheticClientIDPrefix so IsSyntheticClientID recognizes it again on
// unmarshal.
func NewSyntheticClient(id string) fosite.Client {
	return &fosite.DefaultClient{ID: id, Public: true}
}

// IsSyntheticClientID reports whether id was minted by NewSyntheticClient,
// letting a storage backend reconstruct the client locally on unmarshal
// instead of looking it up in the client registry.
func IsSyntheticClientID(id string) bool {
	return strings.HasPrefix(id, SyntheticClientIDPrefix)
}

// ValidateRegisterableClientID rejects a real client registration whose ID
// collides with the SyntheticClientIDPrefix namespace. Synthetic clients are
// minted directly by NewSyntheticClient and never go through RegisterClient,
// so any caller reaching this check — DCR, static delegate-client config, or
// a future registration path — is registering a real, externally-visible
// client. Every ClientRegistry.RegisterClient implementation must call this
// before persisting: without it, a colliding ID would round-trip through
// Redis as a bare unregistered synthetic client (see IsSyntheticClientID),
// silently discarding its real secret, scopes, and grants.
func ValidateRegisterableClientID(id string) error {
	if IsSyntheticClientID(id) {
		return fmt.Errorf("%w: %q", ErrReservedClientID, id)
	}
	return nil
}

// checkConfiguredClientType refuses a non-reserved client that
// registration.MarkConfigured cannot wrap, so a stamped row is always readable
// as stamped. The reserved SPIFFE placeholder is exempt: it is never wrapped.
func checkConfiguredClientType(client fosite.Client) error {
	if isReservedPlaceholder(client) {
		return nil
	}
	if registration.IsConfigured(client) {
		return fmt.Errorf("configured client %q is already stamped; pass the unwrapped client", client.GetID())
	}
	if _, ok := registration.MarkConfigured(client); !ok {
		return fmt.Errorf("configured client %q has unsupported type %T", client.GetID(), client)
	}
	return nil
}

// sameStringSet reports whether a and b contain the same elements as sets:
// order and duplicate count don't matter, only membership. Canonicalisation
// (sort, then dedup) mirrors ScopesHash's approach so the two stay consistent.
func sameStringSet(a, b []string) bool {
	as := slices.Clone(a)
	bs := slices.Clone(b)
	sort.Strings(as)
	sort.Strings(bs)
	as = slices.Compact(as)
	bs = slices.Compact(bs)
	return slices.Equal(as, bs)
}

// clientFingerprint holds the fields ReconcileConfiguredClient compares when a
// configured client is declared over an existing row at the same ID. How much
// of it matters depends on the row's kind (see configuredClientConflict):
// only the reserved kind and, for non-reserved clients, the public class decide
// a conflict; the remaining fields feed the replacement WARN (see
// policyChanged). Client secrets are deliberately excluded -- an
// operator rotating a secret must still be able to reconcile. JWKS keys are
// excluded for the same reason: private_key_jwt key rotation must reconcile
// silently.
//
// Deliberately NOT fosite.Client: fosite.DefaultClient's GetGrantTypes/
// GetResponseTypes substitute an interactive default when the underlying list
// is empty, so a deliberately-empty SPIFFE placeholder compared through that
// interface can mismatch itself. Each backend converts its own representation
// into this type; the comparison exists once, so memory- and Redis-backed
// deployments cannot disagree.
//
// Resources and identity are populated for reserved rows only. A conflict is
// decided from the reserved kind and the public class alone.
type clientFingerprint struct {
	scopes        []string
	audience      []string
	grantTypes    []string
	responseTypes []string
	// redirectURIs is empty for reserved placeholders, which never carry
	// redirect URIs.
	redirectURIs []string
	// tokenEndpointAuthMethod is empty for clients that are not a
	// fosite.OpenIDConnectClient, including unpinned secret clients and
	// reserved placeholders.
	tokenEndpointAuthMethod string
	// resources is the RFC 8707 resource allowlist, the only target list a
	// SPIFFE client has (see resourceScopedClient in spiffe_decorator.go). Only reserved rows
	// carry it: buildStoredClient persists it for them alone.
	resources []string
	// identityFingerprint is the SPIFFE association hash, covering trust
	// domain ref, principal, grant types and methods. Like resources, it is
	// only populated for reserved rows.
	identityFingerprint string
	public              bool
	// reserved marks a SPIFFE static-client placeholder, as opposed to an
	// ordinary configured client such as a delegate.
	reserved bool
}

// policyChanged reports whether the scopes, audience, grant types, redirect
// URIs, token endpoint auth method, resources or SPIFFE association identity
// differ between f and o, for the operator-visible warning when a configured
// client is replaced with a different policy. Response types and JWKS keys
// are deliberately not compared, so a private_key_jwt key rotation replaces
// the stored row silently.
func (f clientFingerprint) policyChanged(o clientFingerprint) bool {
	return !sameStringSet(f.scopes, o.scopes) ||
		!sameStringSet(f.audience, o.audience) ||
		!sameStringSet(f.grantTypes, o.grantTypes) ||
		!sameStringSet(f.redirectURIs, o.redirectURIs) ||
		f.tokenEndpointAuthMethod != o.tokenEndpointAuthMethod ||
		!sameStringSet(f.resources, o.resources) ||
		f.identityFingerprint != o.identityFingerprint
}

// configuredClientConflict decides whether incoming may replace existing at
// the same client ID in ReconcileConfiguredClient, after the backend has
// already refused DCR-issued rows. It returns nil to replace, or an
// ErrAlreadyExists-wrapped error to refuse:
//   - a reserved placeholder and a non-reserved client never replace each
//     other, in either direction, so a DCR or delegate client cannot take over
//     a SPIFFE client ID or the reverse;
//   - two reserved placeholders replace each other whatever differs, so an
//     edited association takes effect on rollout. The placeholder is inert
//     (never admitted for a token; each replica serves its own overlay), so
//     replacing it authorizes nothing differently on this replica;
//   - two non-reserved clients replace each other freely, so a changed
//     scope or audience rolls out on restart, except that a
//     public/confidential flip is refused in either direction. Confidential
//     to public would let refresh tokens issued to a confidential client be
//     used without a secret; the reverse is refused to stay symmetric, since
//     a class change is a different client.
func configuredClientConflict(id string, existing, incoming clientFingerprint) error {
	switch {
	case existing.reserved != incoming.reserved:
		if existing.reserved {
			return fmt.Errorf("%w: client %q is already registered as a different configured client "+
				"(the stored row is a SPIFFE-reserved placeholder)", ErrAlreadyExists, id)
		}
		return fmt.Errorf("%w: client %q is already registered as a different configured client "+
			"(the incoming client is SPIFFE-reserved and the stored one is not)", ErrAlreadyExists, id)
	case existing.reserved:
		return nil
	case existing.public != incoming.public:
		return fmt.Errorf("%w: client %q is already registered as a different configured client "+
			"(public and confidential clients cannot replace each other)", ErrAlreadyExists, id)
	}
	return nil
}

// warnConfiguredClientReplaced logs, after a successful replace, that a
// configured client's scopes, audience, grant types, redirect URIs, token
// endpoint auth method, resources or SPIFFE association identity changed.
// It is the operator's signal for replicas overwriting each other during a
// rolling update and for an edited SPIFFE association taking effect. Secrets and
// the identity hash are never logged; identity_changed appears only as true.
func warnConfiguredClientReplaced(id string, existing, incoming clientFingerprint) {
	if !existing.policyChanged(incoming) {
		return
	}
	attrs := []any{
		"client_id", id,
		"old_scopes", existing.scopes, "new_scopes", incoming.scopes,
		"old_audiences", existing.audience, "new_audiences", incoming.audience,
		"old_grant_types", existing.grantTypes, "new_grant_types", incoming.grantTypes,
		"old_redirect_uris", existing.redirectURIs, "new_redirect_uris", incoming.redirectURIs,
		"old_token_endpoint_auth_method", existing.tokenEndpointAuthMethod,
		"new_token_endpoint_auth_method", incoming.tokenEndpointAuthMethod,
	}
	if !sameStringSet(existing.resources, incoming.resources) {
		attrs = append(attrs, "old_resources", existing.resources, "new_resources", incoming.resources)
	}
	if existing.identityFingerprint != incoming.identityFingerprint {
		attrs = append(attrs, "identity_changed", true)
	}
	slog.Warn("configured client replaced with a different policy", attrs...)
}

// fingerprintOfClient reads a live fosite.Client. Safe here because a
// deliberately-empty client is the live inertPlaceholderClient, whose
// overridden getters correctly return nil on both sides of the comparison.
// resources and identity are read only for a reserved placeholder, mirroring
// buildStoredClient, so both backends compare the same inputs.
func fingerprintOfClient(c fosite.Client) clientFingerprint {
	reserved := isReservedPlaceholder(c)
	var resources []string
	var identityFingerprint string
	if reserved {
		if rc, ok := c.(resourceScopedClient); ok {
			resources = rc.Resources()
		}
		if identity, ok := c.(spiffeIdentityClient); ok {
			identityFingerprint = identity.IdentityFingerprint()
		}
	}
	var tokenEndpointAuthMethod string
	if oidcClient, ok := c.(fosite.OpenIDConnectClient); ok {
		tokenEndpointAuthMethod = oidcClient.GetTokenEndpointAuthMethod()
	}
	return clientFingerprint{
		scopes:                  c.GetScopes(),
		audience:                c.GetAudience(),
		grantTypes:              c.GetGrantTypes(),
		responseTypes:           c.GetResponseTypes(),
		redirectURIs:            c.GetRedirectURIs(),
		tokenEndpointAuthMethod: tokenEndpointAuthMethod,
		resources:               resources,
		identityFingerprint:     identityFingerprint,
		public:                  c.IsPublic(),
		reserved:                reserved,
	}
}

// ClientRegistry provides client registration and lookup operations.
// It embeds fosite.ClientManager for client lookup (GetClient) and adds
// RegisterClient for dynamic client registration (RFC 7591) and
// ReconcileConfiguredClient for operator-declared clients.
type ClientRegistry interface {
	// ClientManager provides client lookup (GetClient)
	fosite.ClientManager

	// RegisterClient registers a new OAuth client. Always create-only: it
	// returns ErrAlreadyExists if a client with the same ID already exists,
	// regardless of the new client's origin. Used by unauthenticated DCR
	// (RFC 7591) and any other caller that must never silently overwrite an
	// existing registration. A client counted against the DCR cap (see
	// ErrClientCapacity) is refused with a *ClientCapacityError when the cap
	// is reached; decorators must propagate it. An existing ID is reported as
	// ErrAlreadyExists before the cap is checked, on both backends.
	RegisterClient(ctx context.Context, client fosite.Client) error

	// UpsertDCRIssuedClient creates or replaces a DCR-issued client at
	// client.GetID(). Unlike RegisterClient (create-only, for the unauthenticated
	// /oauth/register endpoint), this is for callers that independently
	// re-validate the client's authoritative source on every call -- today only
	// CIMDStorageDecorator, which re-fetches and re-validates the document at
	// client.GetID() before calling this. Creates the row if absent. If a row
	// exists, replaces its data and refreshes its TTL only when the existing row
	// is itself DCR-issued; refuses with ErrAlreadyExists if the existing row is
	// NOT DCR-issued (protects a configured/SPIFFE-reconciled client from being
	// clobbered). client MUST carry registration.DCRIssued -- refuses otherwise
	// (mirrors ReconcileConfiguredClient's inverse check). A client that would
	// count against the DCR cap (DCR-issued with an ID that is not a CIMD URL)
	// is refused too: it must go through RegisterClient, which enforces the cap.
	UpsertDCRIssuedClient(ctx context.Context, client fosite.Client) error

	// ReconcileConfiguredClient applies an operator-declared (configured)
	// client: creates it if no client with that ID exists, or replaces the
	// existing record. It refuses with ErrAlreadyExists when:
	//   - the existing record is DCR-issued (registration.DCRIssued);
	//   - one of the two is a reserved SPIFFE placeholder and the other is
	//     not (they never replace each other);
	//   - both are non-reserved and one is public while the other is
	//     confidential.
	// Otherwise two non-reserved clients replace each other, so a changed
	// scope or audience takes effect on restart. Two reserved placeholders
	// also replace each other, whatever differs: a placeholder is inert, so an
	// edited SPIFFE association takes effect on rollout. A replace that
	// changes scopes, audience, grant types, redirect URIs, token endpoint
	// auth method, resources or the SPIFFE identity logs a WARN (resources and
	// identity_changed appear only when changed). The passed client
	// must not itself carry the registration.DCRIssued marker;
	// ReconcileConfiguredClient returns an error if it does. It also returns
	// an error, before writing anything, for a non-reserved client whose
	// concrete type registration.MarkConfigured cannot wrap
	// (*fosite.DefaultClient and *fosite.DefaultOpenIDConnectClient are
	// supported), because the stamp could not be read back.
	//
	// Rows written here belong to ToolHive configuration. GetClient returns
	// them stamped (registration.IsConfigured), so a caller can hide a row
	// the running server's configuration no longer declares. Embedders that
	// register their own clients use RegisterClient, which never stamps. The
	// stamp is not part of the fingerprint comparison above, and a stamped
	// row is never treated as DCR-issued, whatever its TTL.
	ReconcileConfiguredClient(ctx context.Context, client fosite.Client) error

	// RenewClientTTL extends the registration TTL of a DCR-issued client (public or
	// confidential, gated on the registration.DCRIssued marker) so an actively-used
	// client does not expire mid-lifecycle and is not forced to re-register. Call it on a
	// proven-use signal (e.g. a successful token exchange), NOT on an unauthenticated
	// client read such as the /oauth/authorize lookup. Pre-provisioned/static clients
	// carry no marker and this is a no-op for them on both backends. Both backends
	// set the client's expiry to DefaultDCRClientTTL from now, which also raises a
	// newly registered client off its shorter DefaultUnusedDCRClientTTL. A client
	// that no longer exists is left absent. A renewal failure is non-fatal to the
	// caller's primary operation.
	// CIMDStorageDecorator skips URL-shaped (CIMD) client ids: each successful
	// fetch already resets the row's TTL, and not renewing keeps that TTL as the
	// age bound for its token-endpoint persisted-row fallback.
	RenewClientTTL(ctx context.Context, client fosite.Client) error
}

// UpstreamTokenRowID is an opaque, process-local coordination key for one
// logical upstream token row. Callers must not persist, log, or expose it.
type UpstreamTokenRowID string

// upstreamTokenRowID returns a SHA-256 digest of the supplied row-key components.
// Each component is length-prefixed so the encoding is self-delimiting: distinct
// inputs cannot share a canonical representation when a component contains the
// delimiter. Hashing keeps the session ID out of a value that is easy to log.
func upstreamTokenRowID(components ...string) UpstreamTokenRowID {
	h := sha256.New()
	for _, component := range components {
		// hash.Hash.Write never returns an error.
		_, _ = fmt.Fprintf(h, "%d:%s", len(component), component)
	}
	return UpstreamTokenRowID(hex.EncodeToString(h.Sum(nil)))
}

// UpstreamTokenStorage provides storage for tokens obtained from upstream identity providers.
// The auth server exposes this interface via Server.UpstreamTokenStorage() for use by
// middleware that needs to retrieve upstream tokens (e.g., token swap middleware that
// replaces JWT auth with upstream IDP tokens for backend requests).
//
// Tokens are keyed primarily by (sessionID, providerName) to support multiple upstream
// providers per session. Each provider's tokens are stored and retrieved independently.
// A secondary lookup by (userID, providerID) is exposed via GetLatestUpstreamTokensForUser;
// see that method for usage and security contract.
//
// UserKeyedUpstreamStorage changes the keying: rows are addressed by the canonical user
// in the context and the sessionID argument is ignored. Every keyed method returns
// ErrNoCanonicalUser when the context carries no user; writes also refuse a
// tokens.UserID that differs from it. For a row whose UserID is not that user,
// GetUpstreamTokens returns ErrInvalidBinding and GetAllUpstreamTokens skips the
// row and logs it at ERROR. DeleteUpstreamTokens returns an error matching
// errors.ErrUnsupported.
type UpstreamTokenStorage interface {
	// ResolveUpstreamTokenRowID returns an opaque non-empty identity for the
	// (sessionID, providerName) row. Equal physical rows must resolve to equal
	// IDs; implementations must NOT alias rows that are not physically the
	// same row (e.g. two distinct sessionIDs), because the singleflight leader
	// reads and writes under its own sessionID, and aliasing distinct rows
	// would cross credentials between sessions. A backend whose storage key is
	// derived from (sessionID, providerName) may legitimately map two
	// different (sessionID, providerName) pairs to the same ID when they are
	// the same physical row under that key scheme.
	//
	// Resolution must be local and side-effect-free (no I/O): it is called
	// before the singleflight joins, so any I/O here gives every concurrent
	// caller its own round-trip and partially defeats the deduplication. This
	// ID is solely for process-local refresh coordination: callers must not
	// persist, log, or expose it.
	ResolveUpstreamTokenRowID(ctx context.Context, sessionID, providerName string) (UpstreamTokenRowID, error)

	// StoreUpstreamTokens stores the upstream IDP tokens for a session and provider.
	// The providerName identifies which upstream provider these tokens belong to.
	//
	// This is an unconditional overwrite: it does not check what is currently
	// stored. A refresher redeeming a single-use, rotating refresh token MUST
	// use CompareAndSwapUpstreamTokens instead, so that a redemption raced by
	// another process cannot silently clobber a winning write with a stale
	// one. StoreUpstreamTokens remains correct for every other writer (initial
	// login, the OAuth callback), which has no prior row to race against.
	StoreUpstreamTokens(ctx context.Context, sessionID, providerName string, tokens *UpstreamTokens) error

	// CompareAndSwapUpstreamTokens stores tokens for (sessionID, providerName)
	// only if the refresh token currently stored there equals
	// expectedRefreshToken. Pass "" to match a row with no refresh token: no
	// row exists yet, an existing row's RefreshToken field is itself empty, or
	// an existing row was stored as an explicit no-token placeholder (a nil
	// UpstreamTokens, persisted as the backend's null marker). Returns
	// ErrConcurrentRefresh, and leaves the stored row untouched, when the
	// comparison fails — whether because another writer moved the row past
	// expectedRefreshToken, or because the row no longer exists at all (e.g.
	// deleted by logout or evicted by TTL between the caller's read and this
	// write). Callers that need to distinguish those two cases must re-read
	// the row afterward: an unexpired row means a genuine race was lost to
	// another writer; ErrNotFound on that re-read means there was no race to
	// lose — the row was simply gone.
	//
	// # Purpose
	//
	// This is the coordination primitive that makes the STORED row
	// deterministic under concurrent writers across MULTIPLE PROCESSES
	// sharing the same storage backend (e.g. several horizontally-scaled
	// replicas of an application embedding this auth server, behind the same
	// Redis): whichever writer's expected value still matches when its write
	// lands wins, and every losing writer fails instead of silently
	// clobbering the winner. ResolveUpstreamTokenRowID's singleflight dedup is
	// process-local only; it prevents redundant redemptions within one
	// process but cannot stop two different processes from redeeming the same
	// refresh token at the same time. Read the row, redeem it with the
	// upstream provider, then write with expectedRefreshToken set to the
	// RefreshToken value that was actually redeemed.
	//
	// This orders writes to storage; it is NOT by itself a guarantee that
	// concurrent redemption is safe at the upstream provider. Both processes
	// still call the provider before either one's write lands here, so for a
	// provider enforcing strict single-use rotation the provider may see two
	// redemptions of the same refresh token regardless of which process wins
	// the write below, and may revoke the grant. This primitive is fully
	// sufficient only where the provider tolerates a grace/leeway window in
	// which more than one redeemed child stays valid; otherwise closing the
	// gap requires serializing the redemption itself (a lock around the whole
	// read-redeem-write sequence), which is a separate mechanism this method
	// does not provide.
	//
	// Implementations must perform the comparison and the write atomically
	// with respect to any other writer of the same row (e.g. a Lua script on
	// Redis, or a mutex-guarded read-modify-write in memory).
	CompareAndSwapUpstreamTokens(
		ctx context.Context, sessionID, providerName, expectedRefreshToken string, tokens *UpstreamTokens,
	) error

	// GetUpstreamTokens retrieves the upstream IDP tokens for a session and provider.
	// Returns ErrNotFound if the session/provider combination does not exist.
	// Returns ErrExpired if the tokens have expired. When ErrExpired is returned,
	// the token data (including refresh token) is also returned to allow callers
	// to attempt a token refresh.
	// Returns ErrInvalidBinding if binding validation fails.
	GetUpstreamTokens(ctx context.Context, sessionID, providerName string) (*UpstreamTokens, error)

	// GetAllUpstreamTokens retrieves all upstream IDP tokens for a session across all providers.
	// Returns a map of providerName -> tokens. Returns an empty map (not error) for unknown sessions.
	// Includes expired tokens (no expiry filtering at bulk-read level).
	GetAllUpstreamTokens(ctx context.Context, sessionID string) (map[string]*UpstreamTokens, error)

	// DeleteUpstreamTokens removes all upstream IDP tokens for a session (all providers).
	// Returns ErrNotFound if the session does not exist.
	DeleteUpstreamTokens(ctx context.Context, sessionID string) error

	// DeleteUpstreamTokensForProvider removes tokens for a single (sessionID, providerName),
	// leaving sibling providers' rows intact. Deleting an absent row is NOT an error (nil).
	// Used as best-effort cleanup of a refresh token rotated at the IdP but not persisted.
	DeleteUpstreamTokensForProvider(ctx context.Context, sessionID, providerName string) error

	// GetLatestUpstreamTokensForUser returns the most recently stored upstream tokens
	// for (userID, providerID) across any session. The "latest" winner is determined
	// by treating non-expiring rows (zero ExpiresAt — providers like Slack and GitHub
	// OAuth Apps that genuinely never expire) as the strongest candidate, falling
	// back to ExpiresAt descending among finite-expiry rows. This aligns with the
	// rest of the package treating zero ExpiresAt as "alive forever" (see IsExpired,
	// cleanupExpired, marshalUpstreamTokensWithTTL). Both backends use the same
	// rule so the carry-forward decision is consistent regardless of deployment
	// shape.
	//
	// This is a secondary lookup that intentionally bypasses the primary
	// (sessionID, providerName) key. It is used by the OAuth callback to preserve a
	// previously-issued refresh token when the upstream IdP omits refresh_token on
	// re-authorization (e.g. Google without prompt=consent). When a sessionID is
	// available, callers should use GetUpstreamTokens instead. This method mirrors
	// the preservation pattern in upstreamTokenRefresher.RefreshAndStore.
	//
	// # Liveness
	//
	// The returned tokens may be expired. Callers MUST NOT assume liveness; they
	// must handle the expired case (typically by reading only the RefreshToken,
	// which remains usable past the access token's expiry). This method does NOT
	// return ErrExpired and the implementation MUST NOT filter expired rows.
	//
	// # Cross-identity safety
	//
	// The returned record is NOT filtered by upstream subject. The same internal
	// UserID can in principle map to multiple upstream subjects on the same provider
	// (account-linking edge cases or data-integrity issues). Callers MUST verify
	// that prior.UpstreamSubject == currentProviderSubject before reusing any
	// credential from the returned record. The OAuth callback applies this guard;
	// other future callers must do the same.
	//
	// Returns ErrNotFound if no record exists for the (userID, providerID) pair.
	GetLatestUpstreamTokensForUser(ctx context.Context, userID, providerID string) (*UpstreamTokens, error)
}

// UpstreamTokenRefresher can refresh expired upstream tokens using their stored refresh token.
// This is implemented by the auth server and used by the upstreamswap middleware to
// transparently refresh tokens without forcing re-authentication.
type UpstreamTokenRefresher interface {
	// RefreshAndStore refreshes the upstream tokens for the given session using
	// the stored refresh token, stores the new tokens, and returns them.
	// Returns an error if the refresh token is empty, revoked, or the refresh fails.
	RefreshAndStore(ctx context.Context, sessionID string, expired *UpstreamTokens) (*UpstreamTokens, error)
}

// UserStorage provides user and provider identity management operations.
// This interface supports multi-IDP scenarios where a single user can authenticate
// via multiple upstream identity providers (e.g., Google and GitHub).
//
// The User type represents the internal ToolHive identity. Its ID becomes the "sub"
// claim in issued JWTs, providing a stable identity across multiple providers.
//
// ProviderIdentity links a user to a specific upstream provider. The
// (ProviderID, ProviderSubject) pair uniquely identifies an upstream identity.
//
// # Account Linking Security
//
// When implementing account linking (one User with multiple ProviderIdentities),
// callers MUST verify user consent before linking. See OAuth 2.0 Security BCP.
//
// TODO(auth): When implementing double-hop auth (Company IDP -> External IDP),
// add the following to this interface:
//   - DeleteProviderIdentity(providerID, subject) - unlink specific provider
//   - Add Primary field to ProviderIdentity to distinguish Company IDP from linked External IDPs
//   - Add ConsentRecord tracking for external provider linking
type UserStorage interface {
	// CreateUser creates a new user account.
	// Returns ErrAlreadyExists if a user with the same ID already exists.
	// A deployment that provisions users out-of-band (e.g. via SCIM) and never
	// auto-creates them here may return ErrUserNotProvisioned to deny the login
	// instead; the caller (the authorization callback) maps that specifically to
	// an OAuth access_denied response rather than a server error.
	CreateUser(ctx context.Context, user *User) error

	// GetUser retrieves a user by their internal ID.
	// Returns ErrNotFound if the user does not exist.
	GetUser(ctx context.Context, id string) (*User, error)

	// DeleteUser removes a user account.
	// Returns ErrNotFound if the user does not exist.
	DeleteUser(ctx context.Context, id string) error

	// CreateProviderIdentity links a provider identity to a user.
	// For account linking scenarios, caller MUST verify user owns the target User
	// (typically via active authenticated session) before linking a new provider.
	// Returns ErrAlreadyExists if this provider identity is already linked.
	CreateProviderIdentity(ctx context.Context, identity *ProviderIdentity) error

	// GetProviderIdentity retrieves a provider identity by provider ID and subject.
	// This is the primary lookup path during authentication callbacks.
	// Returns ErrNotFound if the identity does not exist.
	GetProviderIdentity(ctx context.Context, providerID, providerSubject string) (*ProviderIdentity, error)

	// UpdateProviderIdentityLastUsed updates the LastUsedAt timestamp for a provider identity.
	// This should be called after each successful authentication via this identity.
	// The timestamp supports OIDC auth_time claim when clients use max_age parameter.
	// Returns ErrNotFound if the identity does not exist.
	UpdateProviderIdentityLastUsed(ctx context.Context, providerID, providerSubject string, lastUsedAt time.Time) error

	// GetUserProviderIdentities returns all provider identities linked to a user.
	// This enables queries like "when did this user last authenticate via any provider"
	// which is needed for OIDC max_age enforcement.
	// Returns an empty slice (not error) if the user exists but has no linked identities.
	// Returns ErrNotFound if the user does not exist.
	GetUserProviderIdentities(ctx context.Context, userID string) ([]*ProviderIdentity, error)
}

// ProviderIdentitySwapper is an optional capability implemented by storage
// backends that support atomic compare-and-swap on a provider identity's
// ownership and (Issuer, SubjectClaim) binding.
//
// It is deliberately not embedded in UserStorage or Storage so external
// storage decorators remain compatible without implementing local row
// replacement. Callers find it through ProviderIdentitySwapperFor, which looks
// underneath only ToolHive's own storage decorators (those marked by the
// unexported storageDecorator interface). An external decorator must implement
// this interface itself, or callers treat the capability as absent. When it is
// absent, sign-in leaves unstamped rows unstamped and refuses a stamped
// mismatch with the handlers package's ErrIdentityBindingMismatch.
//
// A storage wrapper that sits over real provider-identity rows should forward
// this capability. A plain struct{ storage.Storage } embed does not forward it,
// and ProviderIdentitySwapperFor follows Unwrap only through types that carry
// the package's decorator marker, so an outside wrapper must implement the
// method itself. Storage that serves identity rows itself (for example one
// that builds each row from a directory service and refuses writes) should
// leave it unimplemented. It must not fill in Issuer or SubjectClaim on the
// rows it returns unless it computes them exactly as the auth server does,
// because a differing value is refused as a binding mismatch.
//
// Unlike AssertionJWTConsumer, it is not forwarded through each decorator:
// absence is a legitimate state here, and the resolver handles it deliberately.
type ProviderIdentitySwapper interface {
	// CompareAndSwapProviderIdentity atomically updates the row at
	// (replacement.ProviderID, replacement.ProviderSubject) iff
	// replacement.UserID exists, the row currently exists, and the stored
	// row's (UserID, Issuer, SubjectClaim) equals expected's. LinkedAt and
	// LastUsedAt are not part of the comparison.
	//
	// When expected.UserID == replacement.UserID (stamping an unstamped row),
	// the backend updates Issuer and SubjectClaim while preserving the stored
	// LinkedAt and LastUsedAt so concurrent UpdateProviderIdentityLastUsed
	// calls are not clobbered.
	//
	// When expected.UserID != replacement.UserID (replacing a mismatched row),
	// the backend writes replacement in full and moves the reverse-index entry
	// from expected.UserID to replacement.UserID.
	//
	// Returns:
	//   - fosite.ErrInvalidRequest if either argument is nil, required fields
	//     are empty, expected and replacement name different (ProviderID,
	//     ProviderSubject) keys, or replacement omits Issuer or SubjectClaim;
	//   - ErrNotFound if replacement.UserID or the identity row does not exist;
	//   - ErrProviderIdentityChanged if the stored row's (UserID, Issuer,
	//     SubjectClaim) differs from expected.
	CompareAndSwapProviderIdentity(ctx context.Context, expected, replacement *ProviderIdentity) error
}

// Storage combines fosite storage interfaces with ToolHive-specific storage for
// upstream IDP tokens, pending authorization requests, and client registration.
// The auth server requires a Storage implementation; use NewMemoryStorage() for
// single-instance deployments or NewRedisStorage() for distributed deployments.
//
// # Fosite Interface Segregation
//
// Fosite splits storage into separate interfaces (AuthorizeCodeStorage, AccessTokenStorage,
// RefreshTokenStorage, PKCERequestStorage) following the Interface Segregation Principle.
// This enables:
//   - Feature composition: Only enable OAuth features you need
//   - Testing isolation: Mock specific interfaces for focused tests
//   - Clear contracts: Each interface documents its requirements
//
// # Key Design Patterns
//
// All token storage methods store fosite.Requester (not just token values) because token
// validation requires the full authorization context (client, scopes, session).
//
// Methods use two key types:
//   - Signature: Cryptographic token identifier for token-specific operations
//   - Request ID: Grant identifier for finding all tokens from one authorization
//
// See doc.go for comprehensive documentation of fosite's storage design.
type Storage interface {
	// Embed segregated interfaces for IDP tokens, pending authorizations, client registry,
	// and user management for multi-IDP support.
	//
	// DCRCredentialStore is intentionally NOT embedded here: doing so would
	// promote GetDCRCredentials / StoreDCRCredentialsIfAbsent onto every consumer of
	// storage.Storage (handlers, server, registration, etc.), broadening the
	// surface that can read raw client_secret / registration_access_token even
	// when those consumers have no DCR responsibility. Code that legitimately
	// needs DCR access (the runner and authserver constructors) obtains it
	// via an explicit `stor.(DCRCredentialStore)` type assertion at the
	// boundary; the per-backend `var _ DCRCredentialStore = (*MemoryStorage)(nil)`
	// and `var _ DCRCredentialStore = (*RedisStorage)(nil)` checks in
	// memory.go / redis.go provide the compile-time guarantee that production
	// backends satisfy the interface, so the runtime assertion is provably
	// safe at the boundary while keeping the wider Storage surface narrow.
	//
	// DeviceCodeStorage follows the same segregated pattern for the same
	// reason: it is an optional capability (RFC 8628 device flow is off by
	// default), not every Storage implementation needs to support it, and
	// embedding it here would force every future implementation to add all 6
	// methods even when it never enables device flow. Callers that need it
	// (handlers.NewHandler, the deviceflow factory in server_impl.go) obtain
	// it via `stor.(DeviceCodeStorage)` at construction time; the same
	// per-backend `var _ DeviceCodeStorage = (*MemoryStorage)(nil)` /
	// `(*RedisStorage)(nil)` checks provide the compile-time guarantee.
	UpstreamTokenStorage
	PendingAuthorizationStorage
	PendingDeviceLoginStorage
	PendingDeviceConfirmationStorage
	ClientRegistry
	UserStorage

	// AuthorizeCodeStorage provides authorization code storage for the Authorization Code
	// Grant (RFC 6749 Section 4.1). Authorization codes are one-time-use and short-lived.
	// CreateAuthorizeCodeSession stores by code, GetAuthorizeCodeSession retrieves by code,
	// InvalidateAuthorizeCodeSession marks as used (subsequent Gets return ErrInvalidatedAuthorizeCode).
	oauth2.AuthorizeCodeStorage

	// AccessTokenStorage provides access token session storage. Methods use "signature"
	// (derived from token value) as the key for O(1) lookup when validating tokens.
	// The stored fosite.Requester contains the full authorization context including
	// the Session with expiration times via session.GetExpiresAt(fosite.AccessToken).
	oauth2.AccessTokenStorage

	// RefreshTokenStorage provides refresh token session storage. CreateRefreshTokenSession
	// accepts an accessSignature to link refresh tokens to their access tokens for rotation.
	// RotateRefreshToken uses requestID to invalidate both the refresh token and all
	// related access tokens from the same authorization grant.
	//
	// Rotation leaves a tombstone, not a gap, and only the first rotation of a
	// token wins; a second returns fosite.ErrSerializationFailure and changes
	// nothing. GetRefreshTokenSession on a rotated token returns a not-found error
	// during the first recentRotationWindow after rotation, then a requester
	// holding only the request ID together with fosite.ErrInactiveToken, which
	// makes fosite revoke the grant. DeleteRefreshTokenSession on a rotated token
	// returns nil and keeps the tombstone, so a replay always re-runs the revocation.
	oauth2.RefreshTokenStorage

	// TokenRevocationStorage provides token revocation per RFC 7009. RevokeAccessToken
	// and RevokeRefreshToken take requestID (not signature) because RFC 7009 requires
	// revoking a refresh token SHOULD also invalidate associated access tokens, which
	// requires finding all tokens by their common grant identifier.
	oauth2.TokenRevocationStorage

	// PKCERequestStorage provides PKCE challenge/verifier storage (RFC 7636).
	// Stores the code_challenge during authorization, validates code_verifier during
	// token exchange. Keyed by the same code/signature as the authorization code.
	pkce.PKCERequestStorage

	// Health checks connectivity to the storage backend.
	// Returns nil if the storage is healthy and reachable.
	Health(ctx context.Context) error

	// Close releases any resources held by the storage implementation.
	// This should be called when the storage is no longer needed.
	Close() error
}

// cloneConnectTarget returns a copy of c, so a stored record never shares the
// pointer with a caller's.
func cloneConnectTarget(c *ConnectTarget) *ConnectTarget {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}
