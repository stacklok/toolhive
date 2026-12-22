// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"

	"github.com/stacklok/toolhive-core/redisconn"
	"github.com/stacklok/toolhive/pkg/authserver/internal/oauth2jose"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

// nullMarker is used to store nil upstream tokens in Redis.
const nullMarker = "null"

// pastExpiryDCRTTL is the bounded TTL applied when a caller writes DCR
// credentials whose ClientSecretExpiresAt is already in the past. The row is
// still accepted (the resolver decides when to re-register) but it self-evicts
// almost immediately so the store does not hold an already-expired secret
// forever. One second is small enough that no caller can usefully read the
// row, large enough that real Redis applies the TTL reliably (sub-second TTLs
// are technically supported via PEXPIRE but the second-grain TTL command is
// the broadly-tested path), and short enough that operational metrics do not
// confuse this row with a healthy long-lived registration.
const pastExpiryDCRTTL = time.Second

// maxDCRClaimRetries bounds the WATCH/MULTI retry loops of
// StoreDCRCredentialsIfAbsent and UpdateDCRCredentialsIfUnchanged. go-redis
// does not retry Watch internally: a concurrent write to the watched key
// (another replica claiming, refreshing, updating, or evicting the same row)
// aborts the pipelined EXEC with redis.TxFailedErr, which Watch returns to
// the caller unwrapped. Retrying a small, fixed number of times lets a real
// concurrent write during the exact race these methods exist to close
// resolve on its own rather than failing the caller with a spurious error.
// Mirrors maxConfiguredClientReconcileRetries above for the same reason.
const maxDCRClaimRetries = 3

// warnOnCleanupErr logs a warning when a best-effort cleanup operation fails.
//
// Secondary index cleanup in Redis (SRem from reverse-lookup sets, Del of orphaned
// keys) is intentionally best-effort: the primary operation has already succeeded,
// and failing the overall request due to an index cleanup error would be worse than
// leaving a stale entry. Stale index entries are bounded by TTL expiration of the
// underlying keys and are tolerated on read (readers skip missing entries).
//
// TODO: Add a periodic background cleanup job to scan and remove stale entries
// from secondary index sets (KeyTypeReqIDAccess, KeyTypeReqIDRefresh,
// KeyTypeUserUpstream, KeyTypeUserProviders) to prevent unbounded growth.
func warnOnCleanupErr(err error, operation, key string) {
	if err != nil {
		slog.Warn("best-effort index cleanup failed",
			"operation", operation, "key", key, "error", err)
	}
}

// filterIndexMembersByPrefix splits SMEMBERS results into members that share
// this storage instance's key prefix and those that do not. Multi-key
// operations like MGet and Del fail with CROSSSLOT under Redis Cluster when
// any member hashes to a different slot, and a stray un-prefixed entry
// (legacy data, an external admin op, a test fixture) is the most likely
// source of such drift. Filtering at read time turns a hard cluster failure
// into a logged warning, while remaining a no-op on standalone Redis.
func filterIndexMembersByPrefix(prefix string, members []string) (kept, dropped []string) {
	for _, m := range members {
		if strings.HasPrefix(m, prefix) {
			kept = append(kept, m)
		} else {
			dropped = append(dropped, m)
		}
	}
	return kept, dropped
}

// warnDroppedIndexMembers emits a warning for each foreign member returned by
// filterIndexMembersByPrefix so operators can identify the source of cluster-
// incompatible entries. The index key itself is not logged because it embeds
// the session or user ID the index belongs to; the operation name identifies
// which index was read.
func warnDroppedIndexMembers(operation, expectedPrefix string, dropped []string) {
	for _, m := range dropped {
		slog.Warn("dropping foreign index member to prevent CROSSSLOT",
			"operation", operation,
			"expectedPrefix", expectedPrefix, "member", m)
	}
}

// RedisStorage implements the Storage interface backed by Redis.
// Supports standalone mode (single endpoint), Sentinel failover mode, and
// Cluster mode. It provides distributed storage for OAuth2 tokens, authorization
// codes, user data, and pending authorizations, enabling horizontal scaling.
type RedisStorage struct {
	client    redis.UniversalClient
	keyPrefix string

	// maxDCRClients caps the live clients counted by CountsTowardDCRCap; zero
	// means unlimited. The count lives in the KeyTypeDCRClientIdx sorted set,
	// so every replica sharing this Redis enforces one cap.
	maxDCRClients int

	// now is the clock every DCR cap index score, exchange grant TTL and
	// exchange grant expiry decision is computed from. It also stamps the
	// refresh token rotation time and measures the rotation window.
	now func() time.Time
}

// RedisStorageOption configures a RedisStorage.
type RedisStorageOption func(*RedisStorage)

// WithRedisMaxDCRClients sets the cap on live clients counted by
// CountsTowardDCRCap; zero means unlimited. At the cap RegisterClient returns
// a *ClientCapacityError and writes nothing. It panics on a negative n, which
// RunConfig.ResolvedMaxDCRClients already rejects.
func WithRedisMaxDCRClients(n int) RedisStorageOption {
	if n < 0 {
		panic(fmt.Sprintf("max DCR clients must not be negative, got %d", n))
	}
	return func(s *RedisStorage) {
		s.maxDCRClients = n
	}
}

func newRedisStorage(client redis.UniversalClient, keyPrefix string, opts []RedisStorageOption) *RedisStorage {
	s := &RedisStorage{
		client:        client,
		keyPrefix:     keyPrefix,
		maxDCRClients: storage.DefaultMaxDCRClients,
		now:           time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// storedSession is a serializable wrapper for fosite.Requester.
// This allows storing fosite sessions in Redis as JSON.
type storedSession struct {
	ClientID          string              `json:"client_id"`
	RequestedAt       time.Time           `json:"requested_at"`
	RequestedScopes   []string            `json:"requested_scopes"`
	GrantedScopes     []string            `json:"granted_scopes"`
	RequestedAudience []string            `json:"requested_audience"`
	GrantedAudience   []string            `json:"granted_audience"`
	RequestedResource []string            `json:"requested_resource,omitempty"`
	GrantedResource   []string            `json:"granted_resource,omitempty"`
	Form              map[string][]string `json:"form"`
	RequestID         string              `json:"request_id"`
	Session           json.RawMessage     `json:"session"`
}

// NewRedisStorage creates Redis-backed storage. Connection-mode topology,
// timeouts, TLS, and credentials are configured through cfg; keyPrefix is the
// per-tenant key prefix (a single Redis Cluster hash tag combining namespace
// and name — see DeriveKeyPrefix, e.g. "thv:auth:{ns:name}:") and must be
// non-empty.
//
// Connection-mode validation, timeout defaults, client construction (standalone,
// cluster, or sentinel), TLS plumbing, and connectivity verification are
// delegated to the shared toolhive-core redisconn package. cfg.Password may be
// empty when the Redis server does not require authentication (the auth server
// does not mandate ACL auth); the keyPrefix is storage-specific and required.
func NewRedisStorage(
	ctx context.Context, cfg redisconn.Config, keyPrefix string, opts ...RedisStorageOption,
) (*RedisStorage, error) {
	if keyPrefix == "" {
		return nil, errors.New("invalid redis configuration: key prefix is required")
	}

	client, err := redisconn.NewClient(ctx, &cfg)
	if err != nil {
		return nil, err
	}

	return newRedisStorage(client, keyPrefix, opts), nil
}

// NewRedisStorageWithClient creates a RedisStorage with a pre-configured client.
// This is useful for testing with miniredis.
func NewRedisStorageWithClient(
	client redis.UniversalClient, keyPrefix string, opts ...RedisStorageOption,
) *RedisStorage {
	return newRedisStorage(client, keyPrefix, opts)
}

// defaultSessionFactory creates session prototypes for deserialization.
// Name and email are empty because they are preserved in the JWT Extra map
// from the serialized session data during deserialization.
func defaultSessionFactory(subject, idpSessionID, clientID string) oauth2.Session {
	return session.New(subject, idpSessionID, clientID, session.UserClaims{})
}

// Health checks Redis connectivity.
func (s *RedisStorage) Health(ctx context.Context) error {
	if err := s.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis health check failed: %w", err)
	}
	return nil
}

// Close closes the Redis client connection.
func (s *RedisStorage) Close() error {
	return s.client.Close()
}

// -----------------------
// ClientRegistry
// -----------------------

// storedClient is a serializable wrapper for OAuth clients.
type storedClient struct {
	ID            string   `json:"id"`
	ClientName    string   `json:"client_name,omitempty"`
	Secret        []byte   `json:"secret,omitempty"` //nolint:gosec // G117: field legitimately holds sensitive data
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	Scopes        []string `json:"scopes"`
	Audience      []string `json:"audience"`
	// Resources is the RFC 8707 resource allowlist, populated only for a
	// Reserved client that implements ResourceScopedClient (today, always the
	// SPIFFE static-client placeholder). Gated on Reserved rather than the
	// interface check alone so buildStoredClient's write and clientFromStored's
	// read stay symmetric by construction. Nil for every other client shape,
	// and omitted from the JSON encoding in that case.
	Resources           []string `json:"resources,omitempty"`
	IdentityFingerprint string   `json:"identity_fingerprint,omitempty"`
	Public              bool     `json:"public"`
	// TokenEndpointAuthMethod is the auth method registered for the client
	// ("none", "client_secret_basic", "client_secret_post"). Empty means the
	// row predates confidential-client support; see GetClient for how legacy
	// rows are interpreted.
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	// DCRIssued is true when the row was written from a dynamically registered
	// client. It is persisted rather than inferred from the auth method: a
	// pre-provisioned confidential client also carries a method, and inferring
	// from it would hand that permanent client an anti-bloat TTL on its first
	// token request. Rows predating this field unmarshal with DCRIssued=false.
	// DCR mints a new client_id per registration and never rewrites an existing
	// row, so a pre-existing row with no DCRIssued value is itself DCR-issued —
	// it just reads back unmarked. clientFromStored compensates for this on
	// read using the Redis key's TTL as a discriminator: a legacy row with no
	// auth method, Public=true, AND a live TTL on its key is treated as
	// DCR-issued even though the persisted field says otherwise, because
	// RegisterClient only ever wrote that TTL for DCR-issued rows — a
	// pre-provisioned public client (a bare *fosite.DefaultClient) was always
	// written with no TTL. A legacy confidential row (no method, Public=false)
	// is not compensated for — it predates confidential DCR support entirely,
	// so it cannot be DCR-issued.
	DCRIssued bool `json:"dcr_issued,omitempty"`
	// Reserved is true when the row is a SPIFFE static-client durable
	// placeholder (see staticClientPlaceholder in spiffe_decorator.go) —
	// never a real, authenticatable client. It is checked before GrantTypes/
	// ResponseTypes/Secret/Public are trusted on read: clientFromStored
	// re-wraps a Reserved row in the same inert type the placeholder was
	// built with, regardless of what those other fields happen to contain,
	// so the row cannot become issuable via fosite's own zero-value
	// defaulting (see clientFromStored and inertPlaceholderClient).
	Reserved bool `json:"reserved,omitempty"`
	// Configured is true when the row was written by ReconcileConfiguredClient,
	// i.e. it belongs to ToolHive configuration rather than to DCR or an
	// embedder. Only that method sets it; buildStoredClient, RegisterClient and
	// UpsertDCRIssuedClient never do. Precedence on read: reserved > configured
	// > dcr_issued > unmarked. A stamped row is never treated as DCR-issued, so
	// the legacy "public with a TTL" compensation is skipped for it. The field
	// is not part of storedClient.fingerprint, so stamping a row written by an
	// older binary does not read as a policy change. Rows written before this
	// field existed unmarshal with Configured=false.
	Configured bool `json:"configured,omitempty"`
	// JSONWebKeys stores only the inline public keys used by private_key_jwt.
	// JSONWebKeysURI and other assertion material are intentionally not stored.
	JSONWebKeys                       *storedJWKS `json:"jwks,omitempty"`
	TokenEndpointAuthSigningAlgorithm string      `json:"token_endpoint_auth_signing_alg,omitempty"`
}

// storedJWKS is the persisted form of a client's inline key set. Decoding it
// never fails the surrounding row: a key set go-jose rejects (for example an
// RSA modulus above jose.MaxRSAModulusBits, from a registration made before
// the key limits existed) is kept as raw JSON and marked invalid. GetClient
// then answers invalid_client for that row, as it does for keys that fail
// registration.ValidatePrivateKeyJWTClientKeys, instead of a decode error,
// and other readers of the row (overwrite checks, index backfill) still work.
type storedJWKS struct {
	keys    *jose.JSONWebKeySet
	raw     json.RawMessage
	invalid bool
}

func newStoredJWKS(keys *jose.JSONWebKeySet) *storedJWKS {
	if keys == nil {
		return nil
	}
	return &storedJWKS{keys: keys}
}

// MarshalJSON writes an invalid key set back exactly as it was read, so
// rewriting the row does not silently drop it.
func (s storedJWKS) MarshalJSON() ([]byte, error) {
	if s.invalid {
		return s.raw, nil
	}
	return json.Marshal(s.keys)
}

// UnmarshalJSON records a key set that does not decode as invalid rather than
// returning the error.
func (s *storedJWKS) UnmarshalJSON(data []byte) error {
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal(data, &keys); err != nil {
		*s = storedJWKS{raw: slices.Clone(data), invalid: true}
		return nil
	}
	*s = storedJWKS{keys: &keys}
	return nil
}

// keySet returns the decoded key set, or nil when it is absent or invalid.
func (s *storedJWKS) keySet() *jose.JSONWebKeySet {
	if s == nil || s.invalid {
		return nil
	}
	return s.keys
}

// publicJSONWebKeySet copies an inline JWKS while removing private and
// symmetric key material before it is persisted.
func publicJSONWebKeySet(jwks *jose.JSONWebKeySet) *jose.JSONWebKeySet {
	if jwks == nil {
		return nil
	}

	publicKeys := make([]jose.JSONWebKey, 0, len(jwks.Keys))
	for _, key := range jwks.Keys {
		publicKey := key
		if !key.IsPublic() {
			publicKey = key.Public()
		}
		if publicKey.Key != nil && publicKey.IsPublic() {
			publicKeys = append(publicKeys, publicKey)
		}
	}
	return &jose.JSONWebKeySet{Keys: publicKeys}
}

// clientFromStored rebuilds a fosite.Client from its persisted form. hasTTL
// reports whether the Redis key currently carries an expiry (TTL >= 0); it is
// the discriminator used to compensate for the legacy public shape below, and
// is meaningless for rows that carry an explicit DCRIssued marker.
//
// The read logic is two-way so that drift between the Public flag and the
// auth method can only ever *add* secret verification, never remove it:
//
//   - A row with no method recorded covers two populations, both rebuilt as a
//     bare *fosite.DefaultClient: a pre-provisioned non-OIDC client
//     (permanent — RegisterClient only populates the column for
//     fosite.OpenIDConnectClient implementations, so a non-OIDC client will
//     never carry one, by design, not by omission) and a row written before
//     confidential-client support existed (transitional). Neither shape was
//     ever assigned a pinned method — the public one no more than the
//     confidential one — so neither should acquire method enforcement on
//     read-back: fosite only enforces token_endpoint_auth_method on
//     fosite.OpenIDConnectClient implementations, and a bare
//     *fosite.DefaultClient does not satisfy that interface. IsPublic still
//     reports correctly because it reads the Public field directly
//     (fosite.DefaultClient.IsPublic() returns c.Public, uninfluenced by the
//     auth method).
//   - A row with a method was written by registration.New or by
//     registration.NewStaticDelegateClient with a pinned method (the only
//     paths that populate the column), so it is rebuilt as a
//     *fosite.DefaultOpenIDConnectClient — fosite enforces the pinned method
//     at the token endpoint. IsPublic is derived as
//     (Public && method == "none"): a row that somehow carries both
//     Public=true and a secret-based method reads back confidential, forcing
//     secret verification rather than dropping it.
//
// DCR-issued marking: a row is treated as DCR-issued when it was persisted as
// such (stored.DCRIssued — the primary signal, always honored regardless of
// TTL), OR when it has the legacy public shape (no method, Public=true) AND
// the key currently carries a TTL. That second clause exists because rows
// written before the DCRIssued field existed have neither field set, and the
// legacy public shape is ambiguous on its own: it matches both a pre-existing
// DCR-issued public client (which must keep renewing its TTL) and a
// pre-provisioned public client registered as a bare *fosite.DefaultClient
// (which must never acquire one — Redis EXPIRE on a key with no TTL creates
// one). The two are distinguishable by how RegisterClient originally wrote
// the key: DCR-issued rows always got DefaultDCRClientTTL, pre-provisioned
// rows always got none. Gating the legacy-shape compensation on "the key
// currently has a TTL" reproduces that distinction without needing to touch
// the stored JSON. A legacy confidential row (no method, Public=false) is
// never marked regardless of TTL: it predates confidential DCR support
// entirely and cannot be DCR-issued.
//
// A row with Configured set is returned through registration.MarkConfigured
// before either DCR rule above (dcr_issued, legacy public+TTL) is applied.
func clientFromStored(stored storedClient, hasTTL bool) oauth2.Client {
	if stored.Reserved {
		return storage.NewInertPlaceholderClient(
			&oauth2.DefaultClient{
				ID:       stored.ID,
				Scopes:   stored.Scopes,
				Audience: stored.Audience,
				Public:   false,
			},
			stored.Resources,
			stored.IdentityFingerprint,
		)
	}

	method := stored.TokenEndpointAuthMethod
	if method == "" {
		client := &oauth2.DefaultClient{
			ID:            stored.ID,
			ClientSecret:  registration.NewSHA256ClientSecret(stored.Secret),
			RedirectURIs:  stored.RedirectURIs,
			GrantTypes:    stored.GrantTypes,
			ResponseTypes: stored.ResponseTypes,
			Scopes:        stored.Scopes,
			Audience:      stored.Audience,
			Public:        stored.Public,
		}
		if stored.Configured {
			return markConfiguredFromStored(client)
		}
		if stored.DCRIssued || (stored.Public && hasTTL) {
			return registration.MarkDCRIssuedWithName(client, stored.ClientName)
		}
		return client
	}
	jarClient := &oauth2.DefaultJARClient{
		DefaultClient: &oauth2.DefaultClient{
			ID:            stored.ID,
			ClientSecret:  registration.NewSHA256ClientSecret(stored.Secret),
			RedirectURIs:  stored.RedirectURIs,
			GrantTypes:    stored.GrantTypes,
			ResponseTypes: stored.ResponseTypes,
			Scopes:        stored.Scopes,
			Audience:      stored.Audience,
			Public:        stored.Public && method == oauthproto.TokenEndpointAuthMethodNone,
		},
		TokenEndpointAuthMethod:     method,
		JSONWebKeys:                 oauth2jose.ToProviderKeySet(stored.JSONWebKeys.keySet()),
		TokenEndpointAuthSigningAlg: stored.TokenEndpointAuthSigningAlgorithm,
	}
	if stored.Configured {
		return markConfiguredFromStored(jarClient)
	}
	if stored.DCRIssued {
		return registration.MarkDCRIssuedWithName(jarClient, stored.ClientName)
	}
	return jarClient
}

// markConfiguredFromStored stamps a client clientFromStored just rebuilt. Both
// shapes it builds are accepted by MarkConfigured; if that ever changes, the
// row reads back as an inert placeholder instead of unstamped.
func markConfiguredFromStored(client oauth2.Client) oauth2.Client {
	marked, ok := registration.MarkConfigured(client)
	if !ok {
		return storage.NewInertPlaceholderClient(&oauth2.DefaultClient{ID: client.GetID()}, nil, "")
	}
	return marked
}

// buildStoredClient converts client to its serializable form. Record the
// registered auth method when the client exposes one. Clients that don't
// implement oauth2.AuthenticationMethodClient (e.g. pre-provisioned confidential
// clients built as bare *oauth2.DefaultClient) leave the field empty on
// purpose: Public alone carries the meaning it already carries, and
// clientFromStored treats the empty method as a legacy row. Do NOT substitute
// a "none" fallback here — that would silently reclassify a confidential row
// as public on read-back.
func buildStoredClient(client oauth2.Client) storedClient {
	stored := storedClient{
		ID:            client.GetID(),
		Secret:        registration.ClientSecretHash(client.GetClientSecret()),
		RedirectURIs:  client.GetRedirectURIs(),
		GrantTypes:    client.GetGrantTypes(),
		ResponseTypes: client.GetResponseTypes(),
		Scopes:        client.GetScopes(),
		Audience:      client.GetAudience(),
		Public:        client.IsPublic(),
	}
	stored.Reserved = storage.IsReservedPlaceholder(client)
	// Resources and IdentityFingerprint are only ever restored on read for a
	// Reserved row (see clientFromStored); gating the write the same way
	// keeps the two symmetric by construction instead of relying on every
	// ResourceScopedClient/SPIFFEIdentityClient implementation always being
	// Reserved.
	if stored.Reserved {
		if rc, ok := client.(storage.ResourceScopedClient); ok {
			stored.Resources = rc.Resources()
		}
		if identity, ok := client.(storage.SPIFFEIdentityClient); ok {
			stored.IdentityFingerprint = identity.IdentityFingerprint()
		}
	}
	if authClient, ok := client.(oauth2.AuthenticationMethodClient); ok {
		stored.TokenEndpointAuthMethod = registration.RawTokenEndpointAuthMethod(client)
		stored.JSONWebKeys = newStoredJWKS(publicJSONWebKeySet(oauth2jose.FromProviderKeySet(authClient.GetJSONWebKeys())))
		stored.TokenEndpointAuthSigningAlgorithm = authClient.GetTokenEndpointAuthSigningAlg()
	}
	stored.DCRIssued = registration.DCRIssued(client)
	if stored.DCRIssued {
		stored.ClientName = registration.ClientName(client)
	}
	return stored
}

// RegisterClient creates a client in storage. Always create-only via SetNX:
// it atomically returns ErrAlreadyExists when a client with the same ID is
// already registered, regardless of the new client's origin. /oauth/register
// is unauthenticated, so this must never clobber an existing client;
// operator-declared clients reconcile through ReconcileConfiguredClient
// instead.
func (s *RedisStorage) RegisterClient(ctx context.Context, client oauth2.Client) error {
	if registration.IsConfigured(client) {
		return fmt.Errorf("client %q must not carry the configured stamp; use ReconcileConfiguredClient", client.GetID())
	}
	if err := storage.ValidateRegisterableClientID(client.GetID()); err != nil {
		return err
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeClient, client.GetID())
	stored := buildStoredClient(client)

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal client: %w", err)
	}

	if storage.CountsTowardDCRCap(client) {
		return s.registerCountedClient(ctx, key, client.GetID(), data)
	}

	// DCR-issued clients (public and confidential) expire to prevent unbounded
	// growth from unauthenticated dynamic registration; RenewClientTTL raises
	// the TTL on proven use so actively-used clients do not expire. The TTL is
	// keyed on the registration.DCRIssued marker, not IsPublic: a confidential
	// client minted via DCR is exactly the registration an attacker would pile
	// up, while a pre-provisioned confidential client (no marker) must never
	// acquire a TTL — Redis EXPIRE on a key with no TTL creates one, so gating
	// on IsPublic would give an existing permanent client an expiry on its
	// first token request after upgrade.
	ttl := time.Duration(0)
	if registration.DCRIssued(client) {
		ttl = storage.DefaultUnusedDCRClientTTL
	}

	created, err := s.client.SetNX(ctx, key, data, ttl).Result()
	if err != nil {
		return fmt.Errorf("failed to register client: %w", err)
	}
	if !created {
		return fmt.Errorf("%w: client %q", storage.ErrAlreadyExists, client.GetID())
	}
	return nil
}

// DCR cap index scores are expiry times in Unix milliseconds taken from the
// replica's clock (RedisStorage.now) and passed to the scripts as an argument.
// Redis TIME would avoid clock skew between replicas, but it is in the @fast
// ACL category, which the documented auth-server ACL does not grant, so
// using it would break existing ACL-restricted deployments on upgrade. Skew
// under NTP is milliseconds, and its only effect is that an index entry is
// trimmed that much before or after its row expires.

// Status codes returned by registerCountedClientScript.
const (
	registerStatusCreated  int64 = 1
	registerStatusAtCap    int64 = 0
	registerStatusConflict int64 = -1
)

// registerCountedClientScript creates a client counted against the DCR cap.
// KEYS[1] is the client row, KEYS[2] the KeyTypeDCRClientIdx sorted set.
// ARGV: row data, TTL in ms, cap (0 = unlimited), client ID, now in ms.
//
// It reports an existing row first, as the memory store does, then trims
// index entries whose expiry has passed, rejects at the cap, and otherwise
// creates the row and indexes it, all in one atomic step so concurrent
// registrations on any replica cannot overshoot the cap. Returns {1} on
// success, {0, oldest_expiry_ms} at the cap, {-1} when the row already
// exists.
var registerCountedClientScript = redis.NewScript(`
local cap = tonumber(ARGV[3])
local now = tonumber(ARGV[5])
if redis.call('EXISTS', KEYS[1]) == 1 then
	return {-1}
end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
if cap > 0 and redis.call('ZCARD', KEYS[2]) >= cap then
	local oldest = redis.call('ZRANGE', KEYS[2], 0, 0, 'WITHSCORES')
	return {0, tonumber(oldest[2])}
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[2]), ARGV[4])
return {1}
`)

// registerCountedClient runs registerCountedClientScript for a client counted
// against the DCR cap, giving it DefaultUnusedDCRClientTTL.
func (s *RedisStorage) registerCountedClient(ctx context.Context, key, id string, data []byte) error {
	now := s.now()
	res, err := registerCountedClientScript.Run(ctx, s.client,
		[]string{key, s.dcrClientIndexKey()},
		data, storage.DefaultUnusedDCRClientTTL.Milliseconds(), s.maxDCRClients, id, now.UnixMilli(),
	).Slice()
	if err != nil {
		return fmt.Errorf("failed to register client: %w", err)
	}
	if len(res) == 0 {
		return errors.New("failed to register client: empty script reply")
	}
	status, ok := res[0].(int64)
	if !ok {
		return fmt.Errorf("failed to register client: unexpected script status type %T", res[0])
	}
	switch status {
	case registerStatusCreated:
		return nil
	case registerStatusConflict:
		return fmt.Errorf("%w: client %q", storage.ErrAlreadyExists, id)
	case registerStatusAtCap:
		if len(res) < 2 {
			return errors.New("failed to register client: at-cap reply has no oldest expiry")
		}
		oldestMs, ok := res[1].(int64)
		if !ok {
			return fmt.Errorf("failed to register client: unexpected oldest expiry type %T", res[1])
		}
		return storage.NewClientCapacityError(s.maxDCRClients, time.UnixMilli(oldestMs), now)
	default:
		return fmt.Errorf("failed to register client: unexpected script status %d", status)
	}
}

// dcrClientIndexKey returns the KeyTypeDCRClientIdx sorted set key.
func (s *RedisStorage) dcrClientIndexKey() string {
	return s.keyPrefix + storage.KeyTypeDCRClientIdx
}

// CountDCRClients implements DCRClientCounter: the number of index entries
// whose expiry has not passed. It only reads, so a metric collection never
// writes.
func (s *RedisStorage) CountDCRClients(ctx context.Context) (int64, error) {
	minScore := "(" + strconv.FormatInt(s.now().UnixMilli(), 10)
	n, err := s.client.ZCount(ctx, s.dcrClientIndexKey(), minScore, "+inf").Result()
	if err != nil {
		return 0, fmt.Errorf("failed to count DCR clients: %w", err)
	}
	return n, nil
}

// UpsertDCRIssuedClient creates or replaces a DCR-issued client at
// client.GetID(). Unlike RegisterClient (create-only via SetNX), an existing
// row is replaced -- and its TTL refreshed to DefaultDCRClientTTL -- when the
// existing row is itself DCR-issued; it refuses with ErrAlreadyExists when the
// existing row is NOT DCR-issued, protecting a configured/SPIFFE-reconciled
// client from being clobbered. See the ClientRegistry interface doc for the
// full contract.
//
// The read-check-write sequence for an existing key runs inside a Redis
// WATCH/MULTI transaction, mirroring ReconcileConfiguredClient, so a
// concurrent writer cannot interleave between the DCR-issued check and the
// write; see maxConfiguredClientReconcileRetries for why this method retries
// redis.TxFailedErr itself, up to the same bounded count. Unlike
// ReconcileConfiguredClient (ttl=0, permanent), the write here always uses
// DefaultDCRClientTTL: this row is TTL-bounded like any other DCR-issued
// client. A client counted against the DCR cap is refused, so this path can
// neither bypass the cap nor leave the index out of step.
func (s *RedisStorage) UpsertDCRIssuedClient(ctx context.Context, client oauth2.Client) error {
	if !registration.DCRIssued(client) {
		return fmt.Errorf("client %q must carry the DCR-issued marker to use UpsertDCRIssuedClient", client.GetID())
	}
	if err := storage.ValidateRegisterableClientID(client.GetID()); err != nil {
		return err
	}
	if storage.CountsTowardDCRCap(client) {
		return fmt.Errorf("client %q counts against the DCR client cap and must use RegisterClient", client.GetID())
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeClient, client.GetID())
	stored := buildStoredClient(client)
	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal client: %w", err)
	}

	setPipelined := func(tx *redis.Tx) error {
		_, err := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, data, storage.DefaultDCRClientTTL)
			return nil
		})
		return err
	}

	txFn := func(tx *redis.Tx) error {
		existingData, getErr := tx.Get(ctx, key).Bytes()
		if errors.Is(getErr, redis.Nil) {
			return setPipelined(tx)
		}
		if getErr != nil {
			return fmt.Errorf("failed to get existing client: %w", getErr)
		}

		ttl, ttlErr := tx.TTL(ctx, key).Result()
		if ttlErr != nil {
			return fmt.Errorf("failed to get existing client TTL: %w", ttlErr)
		}

		var existingStored storedClient
		if unmarshalErr := json.Unmarshal(existingData, &existingStored); unmarshalErr != nil {
			return fmt.Errorf("failed to unmarshal existing client: %w", unmarshalErr)
		}

		if !registration.DCRIssued(clientFromStored(existingStored, ttl >= 0)) {
			return fmt.Errorf("%w: client %q", storage.ErrAlreadyExists, client.GetID())
		}

		return setPipelined(tx)
	}

	var watchErr error
	for attempt := 0; attempt < maxConfiguredClientReconcileRetries; attempt++ {
		watchErr = s.client.Watch(ctx, txFn, key)
		if !errors.Is(watchErr, redis.TxFailedErr) {
			return watchErr
		}
	}
	return watchErr
}

// fingerprint reads the persisted fields directly rather than going through
// clientFromStored. This matters because fosite.DefaultClient.GetGrantTypes
// and GetResponseTypes each silently substitute a single-element default
// (["authorization_code"] / ["code"]) whenever the underlying field is empty
// (see clientFromStored) — comparing through the reconstructed client would
// report a false mismatch between two rows that both deliberately carry no
// grant/response types, such as the SPIFFE static-client placeholder in
// spiffe_decorator.go reconciling against itself. Reading the stored fields
// directly sidesteps that defaulting entirely.
func (s storedClient) fingerprint() storage.ClientFingerprint {
	return storage.ClientFingerprint{
		Scopes:                  s.Scopes,
		Audience:                s.Audience,
		GrantTypes:              s.GrantTypes,
		ResponseTypes:           s.ResponseTypes,
		RedirectURIs:            s.RedirectURIs,
		TokenEndpointAuthMethod: s.TokenEndpointAuthMethod,
		Resources:               s.Resources,
		IdentityFingerprint:     s.IdentityFingerprint,
		Public:                  s.Public,
		Reserved:                s.Reserved,
	}
}

// maxConfiguredClientReconcileRetries bounds the retry loop
// ReconcileConfiguredClient runs around its WATCH/MULTI transaction. go-redis
// does not retry Watch internally: a concurrent write to the watched key aborts
// the pipelined EXEC with redis.TxFailedErr, which Watch returns to the caller
// unwrapped (see $GOMODCACHE/github.com/redis/go-redis/v9@*/tx.go). Retrying a
// small, fixed number of times lets a real concurrent write during the exact
// race this feature exists to close (see preflightDurableCollisions in
// spiffe_decorator.go) resolve on its own rather than failing the caller's
// startup path with a spurious error.
const maxConfiguredClientReconcileRetries = 5

// ReconcileConfiguredClient applies an operator-declared client: creates it
// if absent, otherwise replaces the existing record unless
// ConfiguredClientConflict refuses (or the record is DCR-issued), in which
// case it returns ErrAlreadyExists. See the ClientRegistry interface doc for
// the full contract.
//
// The read-check-write sequence for an existing key runs inside a Redis
// WATCH/MULTI transaction so a concurrent writer (e.g. a DCR registration on
// another replica racing this reconciliation) cannot interleave between the
// conflict check and the write. Redis aborts the transaction if the
// watched key changed concurrently, and go-redis surfaces that as
// redis.TxFailedErr rather than retrying it — see
// maxConfiguredClientReconcileRetries for why this method retries that error
// itself, up to a bounded count. A configured client is stored with ttl=0
// (operator-declared clients never expire), clearing any TTL the row might
// have inherited.
func (s *RedisStorage) ReconcileConfiguredClient(ctx context.Context, client oauth2.Client) error {
	if registration.DCRIssued(client) {
		return fmt.Errorf("configured client %q must not carry the DCR-issued marker", client.GetID())
	}
	if err := storage.CheckConfiguredClientType(client); err != nil {
		return err
	}
	if err := storage.ValidateRegisterableClientID(client.GetID()); err != nil {
		return err
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeClient, client.GetID())
	stored := buildStoredClient(client)
	stored.Configured = true
	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal client: %w", err)
	}

	setPipelined := func(tx *redis.Tx) error {
		_, err := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, data, 0)
			// A configured client never counts against the DCR cap. The
			// row it replaces cannot be DCR-issued (refused above), but an
			// index entry outliving its expired row would otherwise be
			// counted until its score passes.
			pipe.ZRem(ctx, s.dcrClientIndexKey(), client.GetID())
			return nil
		})
		return err
	}

	// replaced holds the fingerprint of the row the successful attempt
	// overwrote, nil when the key was absent.
	var replaced *storage.ClientFingerprint
	txFn := func(tx *redis.Tx) error {
		existingData, getErr := tx.Get(ctx, key).Bytes()
		if errors.Is(getErr, redis.Nil) {
			return setPipelined(tx)
		}
		if getErr != nil {
			return fmt.Errorf("failed to get existing client: %w", getErr)
		}

		ttl, ttlErr := tx.TTL(ctx, key).Result()
		if ttlErr != nil {
			return fmt.Errorf("failed to get existing client TTL: %w", ttlErr)
		}

		var existingStored storedClient
		if unmarshalErr := json.Unmarshal(existingData, &existingStored); unmarshalErr != nil {
			return fmt.Errorf("failed to unmarshal existing client: %w", unmarshalErr)
		}

		// DCR-issued detection goes through the reconstructed client (not the
		// raw existingStored.DCRIssued field) so it inherits clientFromStored's
		// legacy-row compensation for rows written before the DCRIssued field
		// existed. The fingerprint comparison below deliberately does NOT go
		// through the reconstructed client — see storedClient.fingerprint.
		if registration.DCRIssued(clientFromStored(existingStored, ttl >= 0)) {
			return fmt.Errorf("%w: client %q is DCR-issued, refusing to overwrite with a configured client",
				storage.ErrAlreadyExists, client.GetID())
		}
		existingFP := existingStored.fingerprint()
		if conflictErr := storage.ConfiguredClientConflict(client.GetID(), existingFP, stored.fingerprint()); conflictErr != nil {
			return conflictErr
		}

		replaced = &existingFP
		return setPipelined(tx)
	}

	var watchErr error
	for attempt := 0; attempt < maxConfiguredClientReconcileRetries; attempt++ {
		replaced = nil
		watchErr = s.client.Watch(ctx, txFn, key)
		if !errors.Is(watchErr, redis.TxFailedErr) {
			break
		}
	}
	// replaced is only meaningful when watchErr is nil: the last attempt may
	// have set it before EXEC aborted.
	if watchErr == nil && replaced != nil {
		storage.WarnConfiguredClientReplaced(client.GetID(), *replaced, stored.fingerprint())
	}
	return watchErr
}

// GetClient loads the client by its ID.
//
// The value and the key's TTL are fetched together in one pipelined round
// trip: clientFromStored needs the TTL to disambiguate the legacy public
// client shape (see DCRIssued and clientFromStored for why), and issuing GET
// then TTL as two separate round trips would leave a window where a
// concurrent RenewClientTTL or expiry changes the answer between them.
func (s *RedisStorage) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypeClient, id)

	pipe := s.client.Pipeline()
	getCmd := pipe.Get(ctx, key)
	ttlCmd := pipe.TTL(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("failed to get client: %w", err)
	}

	data, err := getCmd.Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Client not found")
		}
		return nil, fmt.Errorf("failed to get client: %w", err)
	}

	// TTL returns -2 for a missing key (already excluded above by getCmd
	// succeeding) and -1 for a key with no expiry ("persist"); any value >= 0
	// means the key currently carries an expiry.
	ttl, err := ttlCmd.Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get client TTL: %w", err)
	}
	hasTTL := ttl >= 0

	var stored storedClient
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal client: %w", err)
	}

	if stored.JSONWebKeys != nil && stored.JSONWebKeys.invalid {
		slog.DebugContext(ctx, "rejecting client whose signing keys no longer meet server policy",
			"client_id", id, "reason", "stored JSON Web Key Set does not decode")
		return nil, oauth2.ErrInvalidClient.WithHint("client signing keys no longer meet server policy")
	}
	client := clientFromStored(stored, hasTTL)
	if dcrErr := registration.ValidatePrivateKeyJWTClientKeys(client); dcrErr != nil {
		slog.DebugContext(ctx, "rejecting client whose signing keys no longer meet server policy",
			"client_id", id, "reason", dcrErr.ErrorDescription)
		return nil, oauth2.ErrInvalidClient.WithHint("client signing keys no longer meet server policy")
	}
	return client, nil
}

// renewClientTTLScript sets a client row's TTL and, when the client counts
// against the DCR cap, its index score, in one atomic step. KEYS[1] is the
// client row, KEYS[2] the KeyTypeDCRClientIdx sorted set. ARGV: TTL in ms,
// client ID, "1" when counted, now in ms. PEXPIRE on a missing row is a no-op, and the
// index is left alone so an expired client is not re-counted.
var renewClientTTLScript = redis.NewScript(`
if redis.call('PEXPIRE', KEYS[1], ARGV[1]) == 1 and ARGV[3] == '1' then
	redis.call('ZADD', KEYS[2], tonumber(ARGV[4]) + tonumber(ARGV[1]), ARGV[2])
end
return 0
`)

// RenewClientTTL extends a DCR-issued client's registration TTL to DefaultDCRClientTTL.
// This also raises a newly registered client off DefaultUnusedDCRClientTTL on
// its first token exchange, and moves its DCR cap index score to match.
//
// Call this on a proven-use signal — a successful token exchange/refresh — not on a
// client read. GetClient is reached from the unauthenticated front-channel
// /oauth/authorize handler before any authentication, and DCR-issued public clients
// have no secret, so renewing there would let any caller who knows a public client_id
// keep its row alive indefinitely and defeat the anti-bloat TTL. Renewing on token
// issuance ties registration survival to actual use.
//
// Only DCR-issued clients carry a TTL; pre-provisioned clients are stored without one
// and are left untouched. The gate is the registration.DCRIssued marker, not IsPublic:
// EXPIRE on a key with no TTL creates one, so keying on IsPublic would hand an
// existing permanent confidential client an expiry on its first token request after
// upgrade. PEXPIRE on a missing key is a no-op, so a client whose row has already
// expired (or a non-persisted CIMD client) is safely ignored.
func (s *RedisStorage) RenewClientTTL(ctx context.Context, client oauth2.Client) error {
	if client == nil || !registration.DCRIssued(client) {
		return nil
	}
	key := redisKey(s.keyPrefix, storage.KeyTypeClient, client.GetID())
	counted := "0"
	if storage.CountsTowardDCRCap(client) {
		counted = "1"
	}
	return renewClientTTLScript.Run(ctx, s.client,
		[]string{key, s.dcrClientIndexKey()},
		storage.DefaultDCRClientTTL.Milliseconds(), client.GetID(), counted, s.now().UnixMilli(),
	).Err()
}

// CreateClient, UpdateClient, and DeleteClient implement oauth2.ClientRegistrationManager.
// ToolHive manages client persistence through RegisterClient, UpsertDCRIssuedClient,
// and ReconcileConfiguredClient rather than the provider's RFC 7591/7592 handlers.

// CreateClient is unsupported; returns oauth2.ErrNotFound.
func (*RedisStorage) CreateClient(_ context.Context, _ oauth2.Client) error {
	return oauth2.ErrNotFound
}

// UpdateClient is unsupported; returns oauth2.ErrNotFound.
func (*RedisStorage) UpdateClient(_ context.Context, _ string, _ oauth2.Client) error {
	return oauth2.ErrNotFound
}

// DeleteClient is unsupported; returns oauth2.ErrNotFound.
func (*RedisStorage) DeleteClient(_ context.Context, _ string) error {
	return oauth2.ErrNotFound
}

// ClientAssertionJWTValid atomically reserves jti for a short window via
// Redis SET NX, returning oauth2.ErrJTIKnown if it is already reserved or
// was previously consumed and not yet expired. This is the only atomic
// checkpoint in the provider's two-call client-assertion replay protocol (Valid,
// then SetClientAssertionJWT with the real expiry once the rest of the
// assertion has been validated) — an Exists-then-Set pair (the prior
// implementation) lets two concurrent requests presenting the same
// assertion both observe jti as unused before either records it. jti
// length is bounded here too, before it's ever sent to Redis, since the provider
// hands it to us before parsing exp.
func (s *RedisStorage) ClientAssertionJWTValid(ctx context.Context, clientID, jti string) error {
	if len(jti) > server.MaxAssertionJTILength {
		return fmt.Errorf("jti exceeds maximum length of %d bytes", server.MaxAssertionJTILength)
	}

	key := redisClientAssertionJWTKey(s.keyPrefix, clientID, jti)
	_, err := s.client.SetArgs(ctx, key, "1", redis.SetArgs{TTL: storage.AssertionReservationTTL, Mode: "NX"}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return oauth2.ErrJTIKnown
		}
		err = fmt.Errorf("failed to reserve JWT: %w", err)
		server.RecordClientAssertionStoreFailure(ctx, err)
		return err
	}

	// Rolling-upgrade compatibility: pods from before the client-scoped key
	// record the unscoped legacy key with the value "1". Refuse a jti such a
	// pod already consumed, and mirror our own marker there (value
	// legacyClientAssertionScopedMarker, which does not trip this check for other
	// clients) so older pods refuse a replay of an assertion we accepted.
	if err := s.reserveLegacyClientAssertionKey(ctx, jti); err != nil {
		if errors.Is(err, oauth2.ErrJTIKnown) {
			return err
		}
		err = fmt.Errorf("failed to reserve legacy JWT marker: %w", err)
		server.RecordClientAssertionStoreFailure(ctx, err)
		return err
	}
	return nil
}

// legacyClientAssertionScopedMarker is the value client-scoped pods store under
// the legacy unscoped `jwt:{jti}` key. Pods from before the client-scoped key
// store "1" there, which is the only value that counts as a replay for them.
const legacyClientAssertionScopedMarker = "client-scoped"

// reserveLegacyClientAssertionKey returns oauth2.ErrJTIKnown when a pod from
// before the client-scoped key already recorded jti under the unscoped legacy
// key. Otherwise it records a reservation there so such pods see our use. A
// marker another client-scoped pod left is kept as is, so unrelated clients
// that happen to pick the same jti are not refused. Remove this once no
// pre-client-scoped pod can run against the same Redis.
func (s *RedisStorage) reserveLegacyClientAssertionKey(ctx context.Context, jti string) error {
	legacyKey := redisKey(s.keyPrefix, storage.KeyTypeJWT, jti)
	_, err := s.client.SetArgs(ctx, legacyKey, legacyClientAssertionScopedMarker,
		redis.SetArgs{TTL: storage.AssertionReservationTTL, Mode: "NX"}).Result()
	if err == nil {
		return nil
	}
	if !errors.Is(err, redis.Nil) {
		return err
	}
	// The key already exists: decide whose it is.
	val, err := s.client.Get(ctx, legacyKey).Result()
	if errors.Is(err, redis.Nil) {
		// Expired between SetArgs(NX) and Get: attempt to claim it once so older
		// pods observe our reservation; if another caller raced us again,
		// SetClientAssertionJWT's Lua script will ensure the marker is set.
		_, setErr := s.client.SetArgs(ctx, legacyKey, legacyClientAssertionScopedMarker,
			redis.SetArgs{TTL: storage.AssertionReservationTTL, Mode: "NX"}).Result()
		if setErr != nil && !errors.Is(setErr, redis.Nil) {
			return setErr
		}
		return nil
	}
	if err != nil {
		return err
	}
	if val == legacyClientAssertionScopedMarker {
		return nil
	}
	return oauth2.ErrJTIKnown
}

// SetClientAssertionJWT extends jti's replay marker to deadline, which becomes
// the key's TTL as given. The authorization server hands it the marker deadline
// (server.ClientAssertionRetainUntil of the assertion's exp), so the marker
// outlives the clock skew in which the assertion is still accepted. A deadline
// that server.ValidateClientAssertionMarkerDeadline refuses, because it is not
// in the future or too far ahead, is rejected with invalid_client and the key is
// left as ClientAssertionJWTValid reserved it. The ahead bound keeps a
// registered caller from setting a deadline decades out and giving Redis a key
// with a correspondingly enormous TTL. Unconditional overwrite, not a fresh
// atomic check: only the caller that already won ClientAssertionJWTValid's
// reservation reaches this call. The check must precede Set: go-redis sends no
// expiry for a non-positive duration other than -1ns, which it sends as KEEPTTL.
func (s *RedisStorage) SetClientAssertionJWT(ctx context.Context, clientID, jti string, deadline time.Time) error {
	now := time.Now()
	if err := server.ValidateClientAssertionMarkerDeadline(deadline, now); err != nil {
		return err
	}

	key := redisClientAssertionJWTKey(s.keyPrefix, clientID, jti)

	if err := s.client.Set(ctx, key, "1", deadline.Sub(now)).Err(); err != nil {
		err = fmt.Errorf("failed to record client assertion JWT: %w", err)
		server.RecordClientAssertionStoreFailure(ctx, err)
		return err
	}

	// Extend the legacy marker for pods from before the client-scoped key. A
	// Redis error is returned, not skipped: with the marker left at its short
	// reservation TTL, such a pod could accept a replay of this assertion.
	legacyKey := redisKey(s.keyPrefix, storage.KeyTypeJWT, jti)
	if err := extendLegacyClientAssertionKeyScript.Run(ctx, s.client, []string{legacyKey},
		legacyClientAssertionScopedMarker, deadline.Sub(now).Milliseconds(),
	).Err(); err != nil {
		err = fmt.Errorf("failed to record legacy client assertion JWT marker: %w", err)
		server.RecordClientAssertionStoreFailure(ctx, err)
		return err
	}
	return nil
}

// extendLegacyClientAssertionKeyScript writes or lengthens the legacy unscoped
// marker's TTL to ARGV[2] ms atomically. If the key is absent (for example,
// because the short reservation expired between calls), it creates it with
// ARGV[1] and PX ARGV[2]. If the key holds ARGV[1], it extends the TTL only
// upward so another client sharing the jti with a longer deadline cannot have
// its marker shortened. A "1" written by an older pod and a marker with no TTL
// are left untouched. KEYS[1] is the legacy key.
var extendLegacyClientAssertionKeyScript = redis.NewScript(`
local val = redis.call('GET', KEYS[1])
if not val then
	if tonumber(ARGV[2]) > 0 then
		redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
	end
elseif val == ARGV[1] then
	local ttl = redis.call('PTTL', KEYS[1])
	if ttl >= 0 and ttl < tonumber(ARGV[2]) then
		redis.call('PEXPIRE', KEYS[1], ARGV[2])
	end
end
return 0
`)

// ConsumeAssertionJWT atomically records an assertion JWT as consumed until its
// expiry. Reusing an unexpired (purpose, issuer, jti) tuple returns
// oauth2.ErrJTIKnown. Redis errors are returned so callers fail closed rather
// than accepting an assertion whose replay status is unknown.
func (s *RedisStorage) ConsumeAssertionJWT(ctx context.Context, purpose, issuer, jti string, exp time.Time) error {
	ttl := time.Until(exp)
	if ttl <= 0 {
		return nil
	}

	key := redisAssertionJWTKey(s.keyPrefix, purpose, issuer, jti)
	_, err := s.client.SetArgs(ctx, key, "1", redis.SetArgs{TTL: ttl, Mode: "NX"}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return oauth2.ErrJTIKnown
		}
		return fmt.Errorf("consume assertion JWT replay marker: %w", err)
	}
	return nil
}

// -----------------------
// oauth2.AuthorizeCodeStorage
// -----------------------

// CreateAuthorizeCodeSession stores the authorization request for a given authorization code.
func (s *RedisStorage) CreateAuthorizeCodeSession(ctx context.Context, code string, request oauth2.Requester) error {
	if code == "" {
		return oauth2.ErrInvalidRequest.WithHint("authorization code cannot be empty")
	}
	if request == nil {
		return oauth2.ErrInvalidRequest.WithHint("request cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeAuthCode, code)
	ttl := getTTLFromRequester(request, oauth2.AuthorizeCode, storage.DefaultAuthCodeTTL)

	data, err := marshalRequester(request)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	return s.client.Set(ctx, key, data, ttl).Err()
}

// GetAuthorizeCodeSession retrieves the authorization request for a given code.
// Matches memory.go's pattern: get the auth code data first, then check if
// invalidated. InvalidateAuthorizeCodeSession extends the auth code TTL to match
// the invalidation marker, so the data is always available when the marker exists.
func (s *RedisStorage) GetAuthorizeCodeSession(ctx context.Context, code string, _ oauth2.Session) (oauth2.Requester, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypeAuthCode, code)
	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Authorization code not found")
		}
		return nil, fmt.Errorf("failed to get authorization code: %w", err)
	}

	request, err := unmarshalRequester(ctx, data, s)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal request: %w", err)
	}

	// Check if the code has been invalidated.
	invalidatedKey := redisKey(s.keyPrefix, storage.KeyTypeInvalidated, code)
	invalidated, err := s.client.Exists(ctx, invalidatedKey).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to check invalidation status: %w", err)
	}
	if invalidated > 0 {
		// Must return the request along with the error as per fosite documentation.
		// Fosite needs the Requester to extract the request ID for token revocation
		// during replay attack handling (RFC 6819).
		return request, oauth2.ErrInvalidatedAuthorizeCode
	}

	return request, nil
}

// InvalidateAuthorizeCodeSession marks an authorization code as used/invalid.
// It extends the auth code key's TTL to match the invalidation marker, ensuring
// GetAuthorizeCodeSession can always return the Requester alongside
// ErrInvalidatedAuthorizeCode as required by fosite for token revocation.
func (s *RedisStorage) InvalidateAuthorizeCodeSession(ctx context.Context, code string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeAuthCode, code)

	// Check if the code exists
	exists, err := s.client.Exists(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to check authorization code: %w", err)
	}
	if exists == 0 {
		return storage.NotFoundRFC6749Error("Authorization code not found")
	}

	// Atomically: create invalidation marker and extend auth code TTL to match.
	// The auth code data must outlive the invalidation marker so that
	// GetAuthorizeCodeSession can return the Requester for replay detection.
	invalidatedKey := redisKey(s.keyPrefix, storage.KeyTypeInvalidated, code)
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, invalidatedKey, "1", storage.DefaultInvalidatedCodeTTL)
	pipe.Expire(ctx, key, storage.DefaultInvalidatedCodeTTL)
	_, err = pipe.Exec(ctx)
	return err
}

// -----------------------
// oauth2.AccessTokenStorage
// -----------------------

// CreateAccessTokenSession stores the access token session.
func (s *RedisStorage) CreateAccessTokenSession(ctx context.Context, signature string, request oauth2.Requester) error {
	if signature == "" {
		return oauth2.ErrInvalidRequest.WithHint("access token signature cannot be empty")
	}
	if request == nil {
		return oauth2.ErrInvalidRequest.WithHint("request cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeAccess, signature)
	ttl := getTTLFromRequester(request, oauth2.AccessToken, storage.DefaultAccessTokenTTL)

	data, err := marshalRequester(request)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	// Store token, add to request ID index, and set index TTL atomically.
	reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDAccess, request.GetID())
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, key, data, ttl)
	pipe.SAdd(ctx, reqIDKey, signature)
	pipe.Expire(ctx, reqIDKey, ttl)
	_, err = pipe.Exec(ctx)
	return err
}

// GetAccessTokenSession retrieves the access token session by its signature.
func (s *RedisStorage) GetAccessTokenSession(ctx context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypeAccess, signature)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Access token not found")
		}
		return nil, fmt.Errorf("failed to get access token: %w", err)
	}

	return unmarshalRequester(ctx, data, s)
}

// DeleteAccessTokenSession removes the access token session.
func (s *RedisStorage) DeleteAccessTokenSession(ctx context.Context, signature string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeAccess, signature)

	// Get the request first to find the request ID for cleaning up the index
	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return storage.NotFoundRFC6749Error("Access token not found")
		}
		return fmt.Errorf("failed to get access token: %w", err)
	}

	// Delete the token
	if err := s.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete access token: %w", err)
	}

	// Best-effort secondary index cleanup (see warnOnCleanupErr).
	var stored storedSession
	if err := json.Unmarshal(data, &stored); err == nil && stored.RequestID != "" {
		reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDAccess, stored.RequestID)
		warnOnCleanupErr(s.client.SRem(ctx, reqIDKey, signature).Err(), "SRem", reqIDKey)
	}

	return nil
}

// -----------------------
// oauth2.RefreshTokenStorage
// -----------------------

// CreateRefreshTokenSession stores the refresh token session.
func (s *RedisStorage) CreateRefreshTokenSession(
	ctx context.Context, signature string, _ string, request oauth2.Requester,
) error {
	if signature == "" {
		return oauth2.ErrInvalidRequest.WithHint("refresh token signature cannot be empty")
	}
	if request == nil {
		return oauth2.ErrInvalidRequest.WithHint("request cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeRefresh, signature)
	ttl := getTTLFromRequester(request, oauth2.RefreshToken, storage.DefaultRefreshTokenTTL)

	data, err := marshalRequester(request)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	// Store token, add to request ID index, and set index TTL atomically.
	reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDRefresh, request.GetID())
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, key, data, ttl)
	pipe.SAdd(ctx, reqIDKey, signature)
	pipe.Expire(ctx, reqIDKey, ttl)
	_, err = pipe.Exec(ctx)
	return err
}

// UpdateRefreshTokenSession replaces the stored request for an active refresh token.
func (s *RedisStorage) UpdateRefreshTokenSession(
	ctx context.Context, signature string, request oauth2.Requester,
) error {
	if signature == "" {
		return oauth2.ErrInvalidRequest.WithHint("refresh token signature cannot be empty")
	}
	if request == nil {
		return oauth2.ErrInvalidRequest.WithHint("request cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeRefresh, signature)
	ttl := getTTLFromRequester(request, oauth2.RefreshToken, storage.DefaultRefreshTokenTTL)

	data, err := marshalRequester(request)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	_, err = s.client.SetArgs(ctx, key, data, redis.SetArgs{TTL: ttl, Mode: "XX"}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return storage.NotFoundRFC6749Error("Refresh token not found")
		}
		return fmt.Errorf("failed to update refresh token: %w", err)
	}
	return nil
}

// rotatedRefreshTombstone is the value stored under KeyTypeRotatedRefresh.
type rotatedRefreshTombstone struct {
	RequestID   string `json:"request_id"`
	ClientID    string `json:"client_id"`
	RotatedAtMs int64  `json:"rotated_at_ms"`
}

// decodeRotatedRefreshTombstone decodes a tombstone and requires a request ID.
// Its errors name the failed check and carry no token or signature data.
func decodeRotatedRefreshTombstone(data []byte) (rotatedRefreshTombstone, error) {
	var tomb rotatedRefreshTombstone
	if err := json.Unmarshal(data, &tomb); err != nil {
		return rotatedRefreshTombstone{}, fmt.Errorf("rotated refresh token record is not valid JSON: %w", err)
	}
	if tomb.RequestID == "" {
		return rotatedRefreshTombstone{}, errors.New("rotated refresh token record has no request ID")
	}
	return tomb, nil
}

// rotateRefreshTokenScript moves a live refresh token row to a tombstone, in
// one atomic step, only if the row exists.
// KEYS: live row, tombstone, request ID refresh index.
// ARGV: request ID, default TTL in ms, signature, rotation time in Unix ms.
//
// The tombstone records the rotation time and expires with the live row. A key
// on its last millisecond still passes GET but reports a PTTL below 1, which
// SET PX rejects, so the TTL is floored at 1. Returns 1 when the row was moved
// and 0 when it was absent, in which case nothing is written.
var rotateRefreshTokenScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then return 0 end
-- PTTL can be below 1 on a key's last millisecond; SET PX rejects that.
local pttl = redis.call('PTTL', KEYS[1])
if pttl == -1 then pttl = tonumber(ARGV[2]) elseif pttl < 1 then pttl = 1 end
local ok, d = pcall(cjson.decode, data)
local cid = (ok and type(d) == 'table' and type(d.client_id) == 'string') and d.client_id or ''
redis.call('SET', KEYS[2], cjson.encode({request_id = ARGV[1], client_id = cid, rotated_at_ms = tonumber(ARGV[4])}), 'PX', pttl)
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[3], ARGV[3])
return 1
`)

// GetRefreshTokenSession retrieves the refresh token session by its signature.
//
// A live token whose grant is marked revoked is reported as inactive. A rotated
// token is answered in one of two ways. Less than
// RecentRotationWindow after the rotation time stored in its tombstone it is
// reported as not found, which includes a rotation time ahead of this
// replica's clock. After that it is reported as reuse: a requester carrying
// only the request ID is returned together with fosite.ErrInactiveToken, so
// fosite revokes the grant. Both keys are read in one MGET so a concurrent
// rotation cannot make the token look absent.
func (s *RedisStorage) GetRefreshTokenSession(ctx context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	vals, err := s.client.MGet(ctx,
		redisKey(s.keyPrefix, storage.KeyTypeRefresh, signature),
		redisKey(s.keyPrefix, storage.KeyTypeRotatedRefresh, signature),
	).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get refresh token: %w", err)
	}
	if len(vals) != 2 {
		return nil, fmt.Errorf("failed to get refresh token: unexpected MGET reply length %d", len(vals))
	}

	if vals[0] != nil {
		data, err := mgetBytes(vals[0])
		if err != nil {
			return nil, fmt.Errorf("failed to get refresh token: %w", err)
		}
		requester, err := unmarshalRequester(ctx, data, s)
		if err != nil {
			return nil, err
		}
		return s.refuseIfGrantRevoked(ctx, requester)
	}
	if vals[1] == nil {
		return nil, storage.NotFoundRFC6749Error("Refresh token not found")
	}

	data, err := mgetBytes(vals[1])
	if err != nil {
		return nil, fmt.Errorf("failed to get rotated refresh token: %w", err)
	}
	tomb, err := decodeRotatedRefreshTombstone(data)
	if err != nil {
		return nil, err
	}
	if tomb.RotatedAtMs <= 0 {
		return nil, errors.New("rotated refresh token record has a missing or invalid rotated_at_ms")
	}
	if s.now().Sub(time.UnixMilli(tomb.RotatedAtMs)) < storage.RecentRotationWindow {
		return nil, storage.NotFoundRFC6749Error("Refresh token not found")
	}
	return &oauth2.Request{
		ID:     tomb.RequestID,
		Client: &oauth2.DefaultClient{ID: tomb.ClientID},
	}, oauth2.ErrInactiveToken
}

// refuseIfGrantRevoked reports a live refresh token whose grant is marked
// revoked as inactive, so the provider revokes the grant again.
// A failed marker read is returned as a plain error, so no tokens are issued.
func (s *RedisStorage) refuseIfGrantRevoked(ctx context.Context, requester oauth2.Requester) (oauth2.Requester, error) {
	id := requester.GetID()
	if id == "" {
		return requester, nil
	}
	n, err := s.client.Exists(ctx, redisKey(s.keyPrefix, storage.KeyTypeRevokedGrant, id)).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to check revoked grant: %w", err)
	}
	if n > 0 {
		attrs := []any{"request_id", id}
		client := requester.GetClient()
		if client != nil {
			attrs = append(attrs, "client_id", client.GetID())
		}
		slog.Warn("refresh token of a revoked grant refused", attrs...)
		return &oauth2.Request{ID: id, Client: client}, oauth2.ErrInactiveToken
	}
	return requester, nil
}

// mgetBytes returns an MGET element, which go-redis delivers as a string.
func mgetBytes(v any) ([]byte, error) {
	str, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("unexpected value type %T", v)
	}
	return []byte(str), nil
}

// DeleteRefreshTokenSession removes the refresh token session. Deleting the
// signature of a rotated token is how fosite revokes the grant after reuse: it
// returns nil and keeps the tombstone, so every later replay revokes again.
func (s *RedisStorage) DeleteRefreshTokenSession(ctx context.Context, signature string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeRefresh, signature)

	// Get the request first to find the request ID for cleaning up the index
	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return s.deleteRotatedRefreshTokenSession(ctx, signature)
		}
		return fmt.Errorf("failed to get refresh token: %w", err)
	}

	// Delete the token
	if err := s.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete refresh token: %w", err)
	}

	// Best-effort secondary index cleanup (see warnOnCleanupErr).
	var stored storedSession
	if err := json.Unmarshal(data, &stored); err == nil && stored.RequestID != "" {
		reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDRefresh, stored.RequestID)
		warnOnCleanupErr(s.client.SRem(ctx, reqIDKey, signature).Err(), "SRem", reqIDKey)
	}

	return nil
}

// deleteRotatedRefreshTokenSession handles DeleteRefreshTokenSession for a
// signature with no live row. A tombstone means reuse was detected: the grant is
// marked revoked, the reuse warning is logged when the mark is new, and the
// tombstone stays in place. Without a tombstone the token is not found. A
// failed marker write is logged and ignored, because the revocation that follows
// must never be blocked by it.
func (s *RedisStorage) deleteRotatedRefreshTokenSession(ctx context.Context, signature string) error {
	data, err := s.client.Get(ctx, redisKey(s.keyPrefix, storage.KeyTypeRotatedRefresh, signature)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return storage.NotFoundRFC6749Error("Refresh token not found")
		}
		return fmt.Errorf("failed to get rotated refresh token: %w", err)
	}

	tomb, err := decodeRotatedRefreshTombstone(data)
	if err != nil {
		return err
	}

	markerKey := redisKey(s.keyPrefix, storage.KeyTypeRevokedGrant, tomb.RequestID)
	created, err := s.client.SetNX(ctx, markerKey, 1, storage.RevokedGrantTTL).Result()
	switch {
	case err != nil:
		s.logMarkerWriteFailure(ctx, markerKey, tomb, err)
	case created:
		slog.Warn("refresh token reuse detected", "client_id", tomb.ClientID, "request_id", tomb.RequestID)
	default:
		slog.Debug("refresh token reuse replayed", "client_id", tomb.ClientID, "request_id", tomb.RequestID)
	}
	return nil
}

// revokedGrantWriteWarn bounds the warning for a failed marker write to one per
// minute per process, so replaying a dead token cannot drive the log volume.
var revokedGrantWriteWarn = &rate.Sometimes{Interval: time.Minute}

// logMarkerWriteFailure logs a failed revoked-grant marker write. Under an
// out-of-memory error Redis rejects SET NX even when the key exists, so the
// marker is checked first: a marker that exists means this is a replay. The
// check is a read, which still works at maxmemory. A failed check counts as
// "marker not known to exist".
func (s *RedisStorage) logMarkerWriteFailure(
	ctx context.Context, markerKey string, tomb rotatedRefreshTombstone, writeErr error,
) {
	if n, err := s.client.Exists(ctx, markerKey).Result(); err == nil && n > 0 {
		slog.Debug("refresh token reuse replayed", "client_id", tomb.ClientID, "request_id", tomb.RequestID)
		return
	}
	logged := false
	revokedGrantWriteWarn.Do(func() {
		logged = true
		slog.Warn("refresh token reuse detected; failed to record revoked grant",
			"client_id", tomb.ClientID, "request_id", tomb.RequestID, "error", writeErr)
	})
	if !logged {
		slog.Debug("refresh token reuse detected; failed to record revoked grant",
			"client_id", tomb.ClientID, "request_id", tomb.RequestID, "error", writeErr)
	}
}

// RotateRefreshToken moves a refresh token to a tombstone and deletes the
// access tokens issued under the same request ID. Only the first rotation of a
// token wins: when the token's row is already gone, it returns
// fosite.ErrSerializationFailure and changes nothing, because the access
// tokens of that request ID may belong to the winner. A failure of the atomic
// move is returned, so no token pair is issued. The access token cleanup that
// follows is best-effort (see warnOnCleanupErr).
func (s *RedisStorage) RotateRefreshToken(ctx context.Context, requestID string, refreshTokenSignature string) error {
	moved, err := rotateRefreshTokenScript.Run(ctx, s.client,
		[]string{
			redisKey(s.keyPrefix, storage.KeyTypeRefresh, refreshTokenSignature),
			redisKey(s.keyPrefix, storage.KeyTypeRotatedRefresh, refreshTokenSignature),
			redisSetKey(s.keyPrefix, storage.KeyTypeReqIDRefresh, requestID),
		},
		requestID, storage.DefaultRefreshTokenTTL.Milliseconds(), refreshTokenSignature, s.now().UnixMilli(),
	).Int()
	if err != nil {
		return fmt.Errorf("failed to rotate refresh token: %w", err)
	}
	if moved == 0 {
		return fmt.Errorf("refresh token already rotated or revoked: %w", oauth2.ErrSerializationFailure)
	}

	// Delete all access tokens associated with this request ID
	reqIDAccessKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDAccess, requestID)
	signatures, err := s.client.SMembers(ctx, reqIDAccessKey).Result()
	if err == nil {
		for _, sig := range signatures {
			accessKey := redisKey(s.keyPrefix, storage.KeyTypeAccess, sig)
			warnOnCleanupErr(s.client.Del(ctx, accessKey).Err(), "Del", accessKey)
		}
		warnOnCleanupErr(s.client.Del(ctx, reqIDAccessKey).Err(), "Del", reqIDAccessKey)
	}

	return nil
}

// -----------------------
// oauth2.TokenRevocationStorage
// -----------------------

// RevokeAccessToken marks an access token as revoked by request ID.
func (s *RedisStorage) RevokeAccessToken(ctx context.Context, requestID string) error {
	reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDAccess, requestID)
	signatures, err := s.client.SMembers(ctx, reqIDKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("failed to get access token signatures: %w", err)
	}

	for _, sig := range signatures {
		accessKey := redisKey(s.keyPrefix, storage.KeyTypeAccess, sig)
		warnOnCleanupErr(s.client.Del(ctx, accessKey).Err(), "Del", accessKey)
	}

	// Clean up the index
	warnOnCleanupErr(s.client.Del(ctx, reqIDKey).Err(), "Del", reqIDKey)

	return nil
}

// RevokeRefreshToken marks a refresh token as revoked by request ID.
func (s *RedisStorage) RevokeRefreshToken(ctx context.Context, requestID string) error {
	reqIDKey := redisSetKey(s.keyPrefix, storage.KeyTypeReqIDRefresh, requestID)
	signatures, err := s.client.SMembers(ctx, reqIDKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("failed to get refresh token signatures: %w", err)
	}

	for _, sig := range signatures {
		refreshKey := redisKey(s.keyPrefix, storage.KeyTypeRefresh, sig)
		warnOnCleanupErr(s.client.Del(ctx, refreshKey).Err(), "Del", refreshKey)
	}

	// Clean up the index
	warnOnCleanupErr(s.client.Del(ctx, reqIDKey).Err(), "Del", reqIDKey)

	// Mark the grant revoked so any racing successor token written by another
	// replica is refused on first use. Authelia's RevokeRefreshTokenFamily
	// revokes via RevokeRefreshToken directly without calling
	// DeleteRefreshTokenSession on the replayed tombstone.
	if requestID != "" {
		markerKey := redisKey(s.keyPrefix, storage.KeyTypeRevokedGrant, requestID)
		warnOnCleanupErr(s.client.SetNX(ctx, markerKey, 1, storage.RevokedGrantTTL).Err(), "SetNX", markerKey)
	}

	return nil
}

// RevokeRefreshTokenMaybeGracePeriod marks a refresh token as revoked, optionally allowing
// a grace period. For this implementation, we revoke immediately.
func (s *RedisStorage) RevokeRefreshTokenMaybeGracePeriod(ctx context.Context, requestID string, _ string) error {
	return s.RevokeRefreshToken(ctx, requestID)
}

// -----------------------
// pkce.PKCERequestStorage
// -----------------------

// CreatePKCERequestSession stores the PKCE request session.
func (s *RedisStorage) CreatePKCERequestSession(ctx context.Context, signature string, request oauth2.Requester) error {
	if signature == "" {
		return oauth2.ErrInvalidRequest.WithHint("PKCE signature cannot be empty")
	}
	if request == nil {
		return oauth2.ErrInvalidRequest.WithHint("request cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypePKCE, signature)
	ttl := getTTLFromRequester(request, oauth2.AuthorizeCode, storage.DefaultPKCETTL)

	data, err := marshalRequester(request)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	return s.client.Set(ctx, key, data, ttl).Err()
}

// GetPKCERequestSession retrieves the PKCE request session by its signature.
func (s *RedisStorage) GetPKCERequestSession(ctx context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypePKCE, signature)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("PKCE request not found")
		}
		return nil, fmt.Errorf("failed to get PKCE request: %w", err)
	}

	return unmarshalRequester(ctx, data, s)
}

// DeletePKCERequestSession removes the PKCE request session.
func (s *RedisStorage) DeletePKCERequestSession(ctx context.Context, signature string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypePKCE, signature)

	result, err := s.client.Del(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to delete PKCE request: %w", err)
	}
	if result == 0 {
		return storage.NotFoundRFC6749Error("PKCE request not found")
	}

	return nil
}

// SetPKCEChallengeUsed atomically records that clientID used challenge until expiresAt
// per RFC 9700 §2.1.1, returning oauth2.ErrPKCEChallengeReused if an unexpired record
// already exists for that (clientID, challenge) pair.
func (s *RedisStorage) SetPKCEChallengeUsed(ctx context.Context, clientID, challenge string, expiresAt time.Time) error {
	ttl := expiresAt.Sub(s.now())
	if ttl <= 0 {
		return nil
	}

	key := redisPKCEChallengeKey(s.keyPrefix, clientID, challenge)
	_, err := s.client.SetArgs(ctx, key, "1", redis.SetArgs{TTL: ttl, Mode: "NX"}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return oauth2.ErrPKCEChallengeReused
		}
		return fmt.Errorf("failed to record PKCE challenge use: %w", err)
	}
	return nil
}

// -----------------------
// Upstream Token Storage
// -----------------------

// storedUpstreamTokens is a serializable wrapper for UpstreamTokens.
// Time fields use int64 Unix epoch; 0 is the sentinel meaning "not set".
// Neither time field uses omitempty so that 0 is always present and the
// read path can use a consistent != 0 check for both.
type storedUpstreamTokens struct {
	ProviderID       string `json:"provider_id"`
	AccessToken      string `json:"access_token"`  //nolint:gosec // G117: field legitimately holds sensitive data
	RefreshToken     string `json:"refresh_token"` //nolint:gosec // G117: field legitimately holds sensitive data
	IDToken          string `json:"id_token"`
	ExpiresAt        int64  `json:"expires_at"`
	SessionExpiresAt int64  `json:"session_expires_at"`
	UserID           string `json:"user_id"`
	UpstreamSubject  string `json:"upstream_subject"`
	ClientID         string `json:"client_id"`
}

// toUpstreamTokens converts the stored int64 epoch fields to time.Time and returns
// the populated UpstreamTokens. Zero epoch values are preserved as zero time.Time.
func (s *storedUpstreamTokens) toUpstreamTokens() *storage.UpstreamTokens {
	var expiresAt time.Time
	if s.ExpiresAt != 0 {
		expiresAt = time.Unix(s.ExpiresAt, 0)
	}
	var sessionExpiresAt time.Time
	if s.SessionExpiresAt != 0 {
		sessionExpiresAt = time.Unix(s.SessionExpiresAt, 0)
	}
	return &storage.UpstreamTokens{
		ProviderID:       s.ProviderID,
		AccessToken:      s.AccessToken,
		RefreshToken:     s.RefreshToken,
		IDToken:          s.IDToken,
		ExpiresAt:        expiresAt,
		SessionExpiresAt: sessionExpiresAt,
		UserID:           s.UserID,
		UpstreamSubject:  s.UpstreamSubject,
		ClientID:         s.ClientID,
	}
}

// newStoredUpstreamTokens converts tokens to its serializable form, encoding
// zero time.Time fields as epoch 0 -- the "no expiry" sentinel toUpstreamTokens
// decodes back to a zero time.Time (time.Time{}.Unix() itself returns
// -62135596800, not a useful sentinel). Returns nil for nil input.
func newStoredUpstreamTokens(tokens *storage.UpstreamTokens) *storedUpstreamTokens {
	if tokens == nil {
		return nil
	}
	var expiresAtUnix int64
	if !tokens.ExpiresAt.IsZero() {
		expiresAtUnix = tokens.ExpiresAt.Unix()
	}
	var sessionExpiresAtUnix int64
	if !tokens.SessionExpiresAt.IsZero() {
		sessionExpiresAtUnix = tokens.SessionExpiresAt.Unix()
	}
	return &storedUpstreamTokens{
		ProviderID:       tokens.ProviderID,
		AccessToken:      tokens.AccessToken,
		RefreshToken:     tokens.RefreshToken,
		IDToken:          tokens.IDToken,
		ExpiresAt:        expiresAtUnix,
		SessionExpiresAt: sessionExpiresAtUnix,
		UserID:           tokens.UserID,
		UpstreamSubject:  tokens.UpstreamSubject,
		ClientID:         tokens.ClientID,
	}
}

// storeUpstreamTokensScript atomically reads the existing UserID, writes new token
// data, updates the session index set, and updates user reverse-index sets.
// This prevents a race condition where concurrent writes for the same session
// could leave orphaned entries in user sets.
//
// KEYS[1] = per-provider token key (e.g. "thv:auth:{ns:name}:upstream:{sessionID}:{providerName}")
// KEYS[2] = session index set key (e.g. "thv:auth:{ns:name}:upstream:idx:{sessionID}")
// ARGV[1] = new token data (JSON or "null" marker)
// ARGV[2] = TTL in milliseconds
// ARGV[3] = new UserID ("" if no user)
// ARGV[4] = user upstream set key prefix (e.g. "thv:auth:{ns:name}:user:upstream:")
//
// Cluster slot invariant: this script reads oldUserID from KEYS[1] inside the
// script body (atomic with the rest of the work), so the user-set keys are
// constructed dynamically as `ARGV[4] .. userID` rather than being passed as
// declared KEYS. Every dynamically-built key MUST therefore inherit the
// `{ns:name}` hash tag that is baked into ARGV[4] (s.keyPrefix). All callers
// derive ARGV[4] from s.keyPrefix, which DeriveKeyPrefix builds with the
// `{ns:name}` hash tag, so user-set keys land on the same Redis Cluster slot
// as KEYS[1] and KEYS[2]. A future refactor that strips the hash tag — or
// rebuilds setPrefix from raw inputs without the tag — will silently pass on
// standalone Redis and fail with CROSSSLOT under Cluster.
var storeUpstreamTokensScript = redis.NewScript(`
local oldUserID = ""
local existing = redis.call('GET', KEYS[1])
if existing and existing ~= "null" then
    local ok, decoded = pcall(cjson.decode, existing)
    if ok and type(decoded) == "table" and decoded.user_id and decoded.user_id ~= "" then
        oldUserID = decoded.user_id
    end
end
` + upstreamRowWriteAndIndexScriptBody)

// upstreamRowWriteAndIndexScriptBody is the write-and-index Lua fragment
// shared verbatim by storeUpstreamTokensScript (unconditional overwrite) and
// casUpstreamTokensScript (compare-and-swap): it SETs the new value, then
// maintains the session index set's TTL/PERSIST invariants (see the comment
// above), then updates the user reverse-index sets. Both scripts read the
// existing row into oldUserID (and, for the CAS script, existingRefreshToken)
// before this fragment runs, so it is textually identical between the two —
// concatenated in Go rather than duplicated, so a future change to one script's
// write/index behavior cannot silently drift from the other's.
const upstreamRowWriteAndIndexScriptBody = `
local ttlMs = tonumber(ARGV[2])
if ttlMs > 0 then
    redis.call('SET', KEYS[1], ARGV[1], 'PX', ttlMs)
else
    redis.call('SET', KEYS[1], ARGV[1])
end

-- Maintain the session index set's TTL.
--
-- Invariant: the index set must outlive every per-provider key it points to.
--   * If ANY member is non-expiring (ttlMs == 0), the index set must also be
--     persistent. Otherwise the index evicts and we lose the ability to find
--     (and clean up) the per-provider key, leaking it forever.
--   * If ALL members are expiring, the index TTL must be at least the longest
--     member TTL.
--
-- Known trade-off: an in-place rewrite of the same (sessionID, providerName)
-- slot from non-expiring to expiring leaves the index PERSIST'd, even though
-- the rewritten member was the sole persistence anchor. Detecting this would
-- require tracking per-member TTL state in the index, which adds complexity.
-- We accept the trade-off because DeleteUpstreamTokens and session GC clean
-- the index up anyway. This behaviour is pinned by the test
-- "same provider rewrite from non-expiring to expiring keeps PERSIST'd until
-- rewrite" in redis_test.go — a future maintainer who tightens the rule will
-- see that test fail and can find the rationale here.
--
-- We discriminate two cases that look identical AFTER SADD (both have PTTL == -1):
--   1. A fresh set our SADD just created. We own the TTL decision unconditionally.
--   2. An existing set previously PERSIST'd by a non-expiring member. Must stay
--      persistent — applying a TTL here is the bug this script must avoid.
--
-- The trick: read EXISTS BEFORE SADD. SADD creates the set as a side-effect,
-- so post-SADD any "no TTL" state is ambiguous; pre-SADD it is not.
local idxExisted = redis.call('EXISTS', KEYS[2])
redis.call('SADD', KEYS[2], KEYS[1])

if ttlMs == 0 then
    -- This member never expires. Make the index persistent (no-op if already so).
    redis.call('PERSIST', KEYS[2])
elseif idxExisted == 0 then
    -- Fresh set; our SADD created it. Apply our TTL.
    redis.call('PEXPIRE', KEYS[2], ttlMs)
else
    -- Existing set; its TTL summarises prior members.
    local idxTTL = redis.call('PTTL', KEYS[2])
    if idxTTL == -1 then
        -- A previous non-expiring write PERSIST'd it. Leave it alone —
        -- applying a TTL here is the bug we are fixing.
    elseif idxTTL < ttlMs then
        -- Existing TTL is shorter than this member's. Extend.
        redis.call('PEXPIRE', KEYS[2], ttlMs)
    end
    -- else: idxTTL >= ttlMs, index already outlives this member.
end

local newUserID = ARGV[3]
local setPrefix = ARGV[4]

if oldUserID ~= "" and oldUserID ~= newUserID then
    redis.call('SREM', setPrefix .. oldUserID, KEYS[1])
end

if newUserID ~= "" then
    redis.call('SADD', setPrefix .. newUserID, KEYS[1])
end

return 1
`

// casUpstreamTokensScript is the compare-and-swap sibling of
// storeUpstreamTokensScript: it additionally gates the write on the existing
// row's refresh_token matching ARGV[5] before doing anything else, returning
// 0 (no write performed) on a mismatch instead of 1. This is what makes
// CompareAndSwapUpstreamTokens's stored row deterministic when redeeming a
// single-use, rotating upstream refresh token across multiple replicas of an
// application sharing this Redis: a replica whose read is stale by the time
// it tries to write loses the CAS instead of clobbering a winning replica's
// rotated token. (This orders writes to storage; it is not by itself a
// guarantee that the redemption is safe at the upstream provider — see the
// CompareAndSwapUpstreamTokens interface doc.)
//
// KEYS[1] = per-provider token key
// KEYS[2] = session index set key
// ARGV[1] = new token data (JSON or "null" marker)
// ARGV[2] = TTL in milliseconds
// ARGV[3] = new UserID ("" if no user)
// ARGV[4] = user upstream set key prefix
// ARGV[5] = expected refresh token ("" means "no row exists yet, or the
//
//	existing row carries no refresh token")
//
// The write-and-index body is shared verbatim with storeUpstreamTokensScript
// via upstreamRowWriteAndIndexScriptBody — see that constant's doc comment.
var casUpstreamTokensScript = redis.NewScript(`
local oldUserID = ""
local existingRefreshToken = ""
local existing = redis.call('GET', KEYS[1])
if existing and existing ~= "null" then
    local ok, decoded = pcall(cjson.decode, existing)
    if ok and type(decoded) == "table" then
        if decoded.user_id and decoded.user_id ~= "" then
            oldUserID = decoded.user_id
        end
        if decoded.refresh_token then
            existingRefreshToken = decoded.refresh_token
        end
    end
end

if existingRefreshToken ~= ARGV[5] then
    return 0
end
` + upstreamRowWriteAndIndexScriptBody)

// marshalUpstreamTokensWithTTL marshals tokens and calculates TTL.
func marshalUpstreamTokensWithTTL(tokens *storage.UpstreamTokens) ([]byte, time.Duration, error) {
	if tokens == nil {
		return []byte(nullMarker), storage.DefaultAccessTokenTTL, nil
	}

	stored := newStoredUpstreamTokens(tokens)

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return nil, 0, fmt.Errorf("failed to marshal upstream tokens: %w", err)
	}

	// Add DefaultRefreshTokenTTL beyond access token expiry so the refresh token
	// survives in storage for transparent token refresh by the middleware.
	// Zero ExpiresAt means the token never expires; return ttl=0 so the Lua script
	// stores the key without a Redis TTL.
	var ttl time.Duration // zero means no Redis TTL (non-expiring token with no known session bound)
	if !tokens.ExpiresAt.IsZero() {
		ttl = time.Until(tokens.ExpiresAt) + storage.DefaultRefreshTokenTTL
		if ttl <= 0 {
			// Access token and its refresh grace period have both passed — evict promptly.
			ttl = time.Second
		}
	} else if !tokens.SessionExpiresAt.IsZero() {
		ttl = time.Until(tokens.SessionExpiresAt) + storage.DefaultRefreshTokenTTL
		if ttl <= 0 {
			// Session bound and its refresh grace period have both passed — evict promptly.
			ttl = time.Second
		}
	}

	return data, ttl, nil
}

// StoreUpstreamTokens stores the upstream IDP tokens for a session and provider.
// Uses a Lua script to atomically write token data, update the session index set,
// and update user reverse-index sets, preventing race conditions on concurrent writes.
func (s *RedisStorage) StoreUpstreamTokens(
	ctx context.Context,
	sessionID string,
	providerName string,
	tokens *storage.UpstreamTokens,
) error {
	if sessionID == "" {
		return oauth2.ErrInvalidRequest.WithHint("session ID cannot be empty")
	}
	if providerName == "" {
		return oauth2.ErrInvalidRequest.WithHint("provider name cannot be empty")
	}

	key := redisUpstreamKey(s.keyPrefix, sessionID, providerName)
	idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)

	data, ttl, err := marshalUpstreamTokensWithTTL(tokens)
	if err != nil {
		return err
	}

	newUserID := ""
	if tokens != nil {
		newUserID = tokens.UserID
	}

	userSetKeyPrefix := s.keyPrefix + storage.KeyTypeUserUpstream + ":"

	_, err = storeUpstreamTokensScript.Run(ctx, s.client,
		[]string{key, idxKey},
		string(data),
		ttl.Milliseconds(),
		newUserID,
		userSetKeyPrefix,
	).Result()
	if err != nil {
		return fmt.Errorf("failed to store upstream tokens: %w", err)
	}

	return nil
}

// CompareAndSwapUpstreamTokens stores tokens for (sessionID, providerName)
// only if the refresh token currently stored there equals
// expectedRefreshToken; see the interface doc
// (UpstreamTokenStorage.CompareAndSwapUpstreamTokens) for the coordination
// contract. Uses casUpstreamTokensScript so the comparison and the write (and
// its index maintenance) happen as one atomic Redis operation.
func (s *RedisStorage) CompareAndSwapUpstreamTokens(
	ctx context.Context, sessionID, providerName, expectedRefreshToken string, tokens *storage.UpstreamTokens,
) error {
	if sessionID == "" {
		return oauth2.ErrInvalidRequest.WithHint("session ID cannot be empty")
	}
	if providerName == "" {
		return oauth2.ErrInvalidRequest.WithHint("provider name cannot be empty")
	}

	key := redisUpstreamKey(s.keyPrefix, sessionID, providerName)
	idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)

	data, ttl, err := marshalUpstreamTokensWithTTL(tokens)
	if err != nil {
		return err
	}

	newUserID := ""
	if tokens != nil {
		newUserID = tokens.UserID
	}

	userSetKeyPrefix := s.keyPrefix + storage.KeyTypeUserUpstream + ":"

	wrote, err := casUpstreamTokensScript.Run(ctx, s.client,
		[]string{key, idxKey},
		string(data),
		ttl.Milliseconds(),
		newUserID,
		userSetKeyPrefix,
		expectedRefreshToken,
	).Int64()
	if err != nil {
		return fmt.Errorf("failed to compare-and-swap upstream tokens: %w", err)
	}
	if wrote == 0 {
		return storage.ErrConcurrentRefresh
	}

	return nil
}

// ResolveUpstreamTokenRowID returns an opaque ID for process-local refresh
// coordination of a logical upstream-token row.
func (s *RedisStorage) ResolveUpstreamTokenRowID(
	_ context.Context,
	sessionID string,
	providerName string,
) (storage.UpstreamTokenRowID, error) {
	if sessionID == "" {
		return "", oauth2.ErrInvalidRequest.WithHint("session ID cannot be empty")
	}
	if providerName == "" {
		return "", oauth2.ErrInvalidRequest.WithHint("provider name cannot be empty")
	}
	return storage.NewUpstreamTokenRowID(redisUpstreamKey(s.keyPrefix, sessionID, providerName)), nil
}

// GetUpstreamTokens retrieves the upstream IDP tokens for a session and provider.
// Returns a new UpstreamTokens struct deserialized from Redis, which acts as
// a defensive copy - callers cannot modify the stored data by mutating the return value.
func (s *RedisStorage) GetUpstreamTokens(ctx context.Context, sessionID, providerName string) (*storage.UpstreamTokens, error) {
	if sessionID == "" {
		return nil, oauth2.ErrInvalidRequest.WithHint("session ID cannot be empty")
	}
	if providerName == "" {
		return nil, oauth2.ErrInvalidRequest.WithHint("provider name cannot be empty")
	}

	key := redisUpstreamKey(s.keyPrefix, sessionID, providerName)
	return s.getUpstreamTokensFromKey(ctx, key)
}

// GetAllUpstreamTokens retrieves all upstream IDP tokens for a session across all providers.
// Uses SMEMBERS on the session index set to find all provider keys, then MGET to fetch them.
// Returns a map of providerName -> tokens. Returns an empty map for unknown sessions.
func (s *RedisStorage) GetAllUpstreamTokens(ctx context.Context, sessionID string) (map[string]*storage.UpstreamTokens, error) {
	idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)
	result := make(map[string]*storage.UpstreamTokens)

	// Get all provider keys from the session index set
	providerKeys, err := s.client.SMembers(ctx, idxKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return result, nil
		}
		return nil, fmt.Errorf("failed to get upstream token index: %w", err)
	}

	providerKeys, dropped := filterIndexMembersByPrefix(s.keyPrefix, providerKeys)
	warnDroppedIndexMembers("GetAllUpstreamTokens", s.keyPrefix, dropped)

	if len(providerKeys) == 0 {
		return result, nil
	}

	// Fetch all provider tokens in a single MGET
	values, err := s.client.MGet(ctx, providerKeys...).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream tokens: %w", err)
	}

	// The per-provider key format is "{prefix}upstream:{sessionID}:{providerName}"
	// Extract providerName by stripping the prefix + "upstream:{sessionID}:"
	keyPrefix := fmt.Sprintf("%s%s:%s:", s.keyPrefix, storage.KeyTypeUpstream, sessionID)

	for i, val := range values {
		if val == nil {
			continue
		}

		data, ok := val.(string)
		if !ok {
			slog.Warn("skipping upstream token entry: unexpected type", "key", providerKeys[i])
			continue
		}

		tokens, parseErr := unmarshalUpstreamTokens([]byte(data))
		if parseErr != nil && !errors.Is(parseErr, storage.ErrExpired) {
			slog.Warn("skipping corrupt upstream token entry", "key", providerKeys[i], "error", parseErr)
			continue
		}

		// Extract provider name from the key
		providerName := ""
		if len(providerKeys[i]) > len(keyPrefix) {
			providerName = providerKeys[i][len(keyPrefix):]
		}
		if providerName == "" && tokens != nil {
			providerName = tokens.ProviderID
		}

		if providerName != "" {
			result[providerName] = tokens
		}
	}

	return result, nil
}

// DeleteUpstreamTokens removes all upstream IDP tokens for a session (all providers).
// Uses the session index set to find all provider keys and deletes them atomically.
func (s *RedisStorage) DeleteUpstreamTokens(ctx context.Context, sessionID string) error {
	idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)

	// Get all provider keys from the session index set
	providerKeys, err := s.client.SMembers(ctx, idxKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return storage.NotFoundRFC6749Error("Upstream tokens not found")
		}
		return fmt.Errorf("failed to get upstream token index: %w", err)
	}

	providerKeys, dropped := filterIndexMembersByPrefix(s.keyPrefix, providerKeys)
	warnDroppedIndexMembers("DeleteUpstreamTokens", s.keyPrefix, dropped)

	if len(providerKeys) == 0 {
		return storage.NotFoundRFC6749Error("Upstream tokens not found")
	}

	// Collect UserIDs for reverse-index cleanup before deleting
	var userIDs []string
	for _, providerKey := range providerKeys {
		data, getErr := s.client.Get(ctx, providerKey).Bytes()
		if getErr != nil {
			continue
		}
		if string(data) != nullMarker {
			var stored storedUpstreamTokens
			if unmarshalErr := json.Unmarshal(data, &stored); unmarshalErr == nil && stored.UserID != "" {
				userIDs = append(userIDs, stored.UserID)
			}
		}
	}

	// Delete all provider keys and the index set
	keysToDelete := append(slices.Clone(providerKeys), idxKey)
	if err := s.client.Del(ctx, keysToDelete...).Err(); err != nil {
		return fmt.Errorf("failed to delete upstream tokens: %w", err)
	}

	// Best-effort secondary index cleanup for user:upstream sets
	for _, userID := range userIDs {
		userUpstreamSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserUpstream, userID)
		for _, providerKey := range providerKeys {
			warnOnCleanupErr(s.client.SRem(ctx, userUpstreamSetKey, providerKey).Err(), "SRem", userUpstreamSetKey)
		}
	}

	return nil
}

// deleteUpstreamTokensForProviderScript atomically removes one provider's row
// and its members in the session index and user reverse-index sets, so a
// concurrent write to the same row cannot leave a live row missing from them.
//
// KEYS[1] = per-provider token key
// KEYS[2] = session index set key
// ARGV[1] = user upstream set key prefix (e.g. "thv:auth:{ns:name}:user:upstream:")
//
// The user-set key is built as `ARGV[1] .. userID` from the stored row, with
// the same cluster slot invariant as storeUpstreamTokensScript (see the
// comment there): ARGV[1] must come from s.keyPrefix so it carries the
// `{ns:name}` hash tag.
//
// Placeholder, undecodable, or user-less rows are still deleted and removed
// from KEYS[2]; only the user-set removal is skipped.
//
// KEYS[2] and the user set are type-checked before anything is changed. If
// either holds a non-set value the script returns a WRONGTYPE error with the
// row and both sets untouched. Checking first matters because Redis does not
// roll back a script that fails partway: a failed SREM after the DEL would
// lose the row, the only record of which user set to clean up.
//
// The return value is unused but must be non-nil, since go-redis maps a nil
// reply to redis.Nil.
var deleteUpstreamTokensForProviderScript = redis.NewScript(`
local userID = ""
local existing = redis.call('GET', KEYS[1])
if existing and existing ~= "null" then
    local ok, decoded = pcall(cjson.decode, existing)
    if ok and type(decoded) == "table" and type(decoded.user_id) == "string" and decoded.user_id ~= "" then
        userID = decoded.user_id
    end
end
local function isSetOrNone(k)
    -- TYPE returns a status reply, which Lua sees as a table with an ok field.
    local t = redis.call('TYPE', k).ok
    return t == 'set' or t == 'none'
end
if not isSetOrNone(KEYS[2]) then
    return redis.error_reply('WRONGTYPE upstream session index key is not a set')
end
if userID ~= "" and not isSetOrNone(ARGV[1] .. userID) then
    return redis.error_reply('WRONGTYPE upstream user set key is not a set')
end
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], KEYS[1])
if userID ~= "" then
    redis.call('SREM', ARGV[1] .. userID, KEYS[1])
end
return 1
`)

// DeleteUpstreamTokensForProvider removes tokens for a single (sessionID, providerName),
// leaving sibling providers' rows intact. Absent row returns nil.
//
// The row and its index members are removed by one Lua script, and any Redis
// error is returned. A session index key or user set holding a non-set value
// fails the call with WRONGTYPE before anything is changed: the row, the
// session index and the user set are all left untouched. The session index
// key itself is not deleted; Redis drops a set when its last member is removed.
func (s *RedisStorage) DeleteUpstreamTokensForProvider(ctx context.Context, sessionID, providerName string) error {
	if sessionID == "" {
		return oauth2.ErrInvalidRequest.WithHint("session ID cannot be empty")
	}
	if providerName == "" {
		return oauth2.ErrInvalidRequest.WithHint("provider name cannot be empty")
	}

	key := redisUpstreamKey(s.keyPrefix, sessionID, providerName)
	idxKey := redisSetKey(s.keyPrefix, storage.KeyTypeUpstreamIdx, sessionID)
	userSetKeyPrefix := s.keyPrefix + storage.KeyTypeUserUpstream + ":"

	if err := deleteUpstreamTokensForProviderScript.Run(ctx, s.client,
		[]string{key, idxKey}, userSetKeyPrefix,
	).Err(); err != nil {
		return fmt.Errorf("failed to delete upstream tokens for provider: %w", err)
	}
	return nil
}

// GetLatestUpstreamTokensForUser returns the upstream token row for (userID, providerID)
// with the highest ExpiresAt across all sessions.
//
// Expired tokens (past ExpiresAt) are returned so callers can use the refresh
// token; filtering by access-token expiry is the caller's responsibility.
// See the interface declaration in types.go for the full contract.
func (s *RedisStorage) GetLatestUpstreamTokensForUser(
	ctx context.Context,
	userID string,
	providerID string,
) (*storage.UpstreamTokens, error) {
	if userID == "" {
		return nil, oauth2.ErrInvalidRequest.WithHint("user ID cannot be empty")
	}
	if providerID == "" {
		return nil, oauth2.ErrInvalidRequest.WithHint("provider ID cannot be empty")
	}

	setKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserUpstream, userID)

	members, err := s.client.SMembers(ctx, setKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("failed to get user upstream index: %w", err)
	}

	members, dropped := filterIndexMembersByPrefix(s.keyPrefix, members)
	warnDroppedIndexMembers("GetLatestUpstreamTokensForUser", s.keyPrefix, dropped)

	if len(members) == 0 {
		return nil, storage.NotFoundRFC6749Error("Upstream tokens not found")
	}

	values, err := s.client.MGet(ctx, members...).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream tokens: %w", err)
	}

	var winner *storedUpstreamTokens
	for i, val := range values {
		stored, ok := parseUserUpstreamEntry(val, userID, providerID, members[i])
		if !ok {
			continue
		}

		// Tie-breaker: prefer non-expiring rows (ExpiresAt == 0, the no-expiry
		// sentinel for providers like Slack and GitHub OAuth Apps). Among finite
		// expiries, the latest wins. This aligns with the rest of the package
		// treating zero ExpiresAt as "alive forever".
		if winner == nil || compareExpiryInt64(stored.ExpiresAt, winner.ExpiresAt) > 0 {
			winner = stored
		}
	}

	if winner == nil {
		return nil, storage.NotFoundRFC6749Error("Upstream tokens not found")
	}

	return winner.toUpstreamTokens(), nil
}

// compareExpiryInt64 is the int64 (Unix-epoch) variant of compareExpiry. Zero
// (no-expiry sentinel) ranks latest; among finite epochs, the larger ranks
// latest. Returns -1/0/+1.
func compareExpiryInt64(a, b int64) int {
	switch {
	case a == 0 && b == 0:
		return 0
	case a == 0:
		return 1
	case b == 0:
		return -1
	case a > b:
		return 1
	case a < b:
		return -1
	}
	return 0
}

// parseUserUpstreamEntry parses one raw Redis value from the user-upstream index
// and returns the decoded storedUpstreamTokens together with a match flag.
// It returns (nil, false) for nil values, type mismatches, deletion tombstones,
// JSON decode errors, and rows whose UserID or ProviderID does not match the
// requested userID / providerID. keyName is used only for warning log messages.
//
// The UserID comparison makes the ownership postcondition hold on the row
// itself rather than on the index that named it. The index is keyed by user and
// every writer files a row under its own UserID, so a foreign row is not
// reachable today; the set has no TTL and is never garbage collected, which
// makes it the one index where dead members accumulate, and the memory backend
// already recomputes the same check while scanning.
func parseUserUpstreamEntry(val any, userID, providerID, keyName string) (*storedUpstreamTokens, bool) {
	if val == nil {
		// Dangling set member: the per-provider key has been TTL-evicted.
		// Skip it; the next write will clean up the index entry (best-effort).
		return nil, false
	}

	data, ok := val.(string)
	if !ok {
		slog.Warn("skipping upstream token entry: unexpected type", "key", keyName)
		return nil, false
	}

	if data == nullMarker {
		// Deletion tombstone — treat as absent.
		return nil, false
	}

	var stored storedUpstreamTokens
	if unmarshalErr := json.Unmarshal([]byte(data), &stored); unmarshalErr != nil {
		slog.Warn("skipping corrupt upstream token entry", "key", keyName, "error", unmarshalErr)
		return nil, false
	}

	if stored.UserID != userID || stored.ProviderID != providerID {
		return nil, false
	}

	return &stored, true
}

// getUpstreamTokensFromKey retrieves and deserializes upstream tokens from a specific Redis key.
func (s *RedisStorage) getUpstreamTokensFromKey(ctx context.Context, key string) (*storage.UpstreamTokens, error) {
	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Upstream tokens not found")
		}
		return nil, fmt.Errorf("failed to get upstream tokens: %w", err)
	}

	return unmarshalUpstreamTokens(data)
}

// unmarshalUpstreamTokens deserializes upstream tokens from JSON bytes.
func unmarshalUpstreamTokens(data []byte) (*storage.UpstreamTokens, error) {
	// Handle null marker
	if string(data) == nullMarker {
		return nil, nil
	}

	var stored storedUpstreamTokens
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal upstream tokens: %w", err)
	}

	tokens := stored.toUpstreamTokens()

	// tokens.ExpiresAt is zero when the stored epoch was 0 (the write path stores
	// 0 for zero time.Time, which toUpstreamTokens leaves as the zero time). Skip
	// the expiry check in that case since Redis TTL handles the actual expiration.
	// Return tokens along with ErrExpired so callers can use the refresh token.
	if !tokens.ExpiresAt.IsZero() && time.Now().After(tokens.ExpiresAt) {
		return tokens, storage.ErrExpired
	}

	return tokens, nil
}

// -----------------------
// DCR Credentials Storage
// -----------------------

// storedDCRCredentials is the on-the-wire JSON representation of DCRCredentials.
// Time fields use int64 Unix epoch; 0 is the sentinel meaning "not set", matching
// the storedUpstreamTokens convention. ClientSecretExpiresAt == 0 specifically
// encodes the RFC 7591 §3.2.1 "client_secret does not expire" semantics, in
// which case StoreDCRCredentialsIfAbsent persists the entry without a Redis TTL.
type storedDCRCredentials struct {
	// Embed the canonical key so a row recovered without its lookup key
	// (e.g. via SCAN during diagnostics) still self-identifies.
	KeyIssuer      string `json:"key_issuer"`
	KeyUpstreamID  string `json:"key_upstream_id"`
	KeyRedirectURI string `json:"key_redirect_uri"`
	KeyScopesHash  string `json:"key_scopes_hash"`
	// Omitted when empty so rows written before the field existed and rows
	// without a rotation key share one wire shape.
	KeyRotationKey string `json:"key_rotation_key,omitempty"`

	ProviderName string `json:"provider_name,omitempty"`

	ClientID                string `json:"client_id"`
	ClientSecret            string `json:"client_secret,omitempty"` //nolint:gosec // G117: field legitimately holds sensitive data
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`

	// Bearer token for the RFC 7592 management endpoint.
	//nolint:gosec // G117: field legitimately holds sensitive data
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string `json:"registration_client_uri,omitempty"`

	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`

	CreatedAt             int64 `json:"created_at"`
	ClientSecretExpiresAt int64 `json:"client_secret_expires_at"`
}

// newStoredDCRCredentials converts creds to its stored form, mirroring
// newStoredUpstreamTokens. Time fields are truncated to Unix seconds; a zero
// time.Time becomes the 0 "not set" sentinel.
func newStoredDCRCredentials(creds *storage.DCRCredentials) storedDCRCredentials {
	stored := storedDCRCredentials{
		KeyIssuer:               creds.Key.Issuer,
		KeyUpstreamID:           creds.Key.UpstreamID,
		KeyRedirectURI:          creds.Key.RedirectURI,
		KeyScopesHash:           creds.Key.ScopesHash,
		KeyRotationKey:          creds.Key.RotationKey,
		ProviderName:            creds.ProviderName,
		ClientID:                creds.ClientID,
		ClientSecret:            creds.ClientSecret,
		TokenEndpointAuthMethod: creds.TokenEndpointAuthMethod,
		RegistrationAccessToken: creds.RegistrationAccessToken,
		RegistrationClientURI:   creds.RegistrationClientURI,
		AuthorizationEndpoint:   creds.AuthorizationEndpoint,
		TokenEndpoint:           creds.TokenEndpoint,
	}
	if !creds.CreatedAt.IsZero() {
		stored.CreatedAt = creds.CreatedAt.Unix()
	}
	if !creds.ClientSecretExpiresAt.IsZero() {
		stored.ClientSecretExpiresAt = creds.ClientSecretExpiresAt.Unix()
	}
	return stored
}

// toDCRCredentials decodes the stored form back into the public type, mirroring
// storedUpstreamTokens.toUpstreamTokens. Zero epoch values become the zero
// time.Time, preserving the "not set" sentinel.
func (s *storedDCRCredentials) toDCRCredentials() *storage.DCRCredentials {
	var createdAt time.Time
	if s.CreatedAt != 0 {
		createdAt = time.Unix(s.CreatedAt, 0)
	}
	var clientSecretExpiresAt time.Time
	if s.ClientSecretExpiresAt != 0 {
		clientSecretExpiresAt = time.Unix(s.ClientSecretExpiresAt, 0)
	}
	return &storage.DCRCredentials{
		Key: dcrkey.Key{
			Issuer:      s.KeyIssuer,
			UpstreamID:  s.KeyUpstreamID,
			RedirectURI: s.KeyRedirectURI,
			ScopesHash:  s.KeyScopesHash,
			RotationKey: s.KeyRotationKey,
		},
		ProviderName:            s.ProviderName,
		ClientID:                s.ClientID,
		ClientSecret:            s.ClientSecret,
		TokenEndpointAuthMethod: s.TokenEndpointAuthMethod,
		RegistrationAccessToken: s.RegistrationAccessToken,
		RegistrationClientURI:   s.RegistrationClientURI,
		AuthorizationEndpoint:   s.AuthorizationEndpoint,
		TokenEndpoint:           s.TokenEndpoint,
		CreatedAt:               createdAt,
		ClientSecretExpiresAt:   clientSecretExpiresAt,
	}
}

// StoreDCRCredentialsIfAbsent claims creds.Key for creds via a Redis
// WATCH/MULTI compare-and-set (the same pattern ReconcileConfiguredClient
// uses above), returning the authoritative durable value: creds itself on a
// successful claim, or the existing winner's credentials when the key
// already holds a live (non-expired) entry. Callers MUST use the returned
// value — RFC 7591 dynamic registration mints a unique client_id/client_secret
// on every call, so two replicas racing a cache miss for the same Key
// register genuinely different OAuth clients with the upstream, and only the
// value the durable store agrees to is a credential either replica actually
// holds. Defensive copy is provided implicitly by JSON serialisation —
// caller mutations after the call cannot reach the persisted bytes.
//
// # Expired existing rows are claimable
//
// An existing row whose ClientSecretExpiresAt is non-zero and already in the
// past is treated as absent, mirroring MemoryStorage.StoreDCRCredentialsIfAbsent:
// it is overwritten with creds rather than handed back as if it were still
// the authoritative winner — but only when creds itself is fresher (creds'
// own ClientSecretExpiresAt is zero or still in the future). When both the
// existing row and the incoming creds are already expired — the startup
// case where many replicas independently re-resolve a dead upstream
// registration and each mints equally-stale credentials — the existing row
// is returned as-is instead. Overwriting would gain nothing there, and
// without this guard every concurrent claimant would keep re-observing an
// expired row and re-entering the write path, risking exhausting
// maxDCRClaimRetries under contention instead of converging the way the
// genuinely-absent case does. WATCH still guards the overwrite path: if
// another replica claims or refreshes the same key between our GET and our
// SET, EXEC aborts with redis.TxFailedErr and the loop below retries, so
// this does not reopen the double-registration race the NX-based
// predecessor of this method was built to close — it only changes what
// happens when the existing row is provably expired.
//
// This means a caller CAN receive an already-expired credential back from
// this call — deliberately, per the above, rather than as an oversight. The
// only thing that later re-checks an expiry against ResolveCredentials'
// cache is lookupCachedResolution, which only runs on a *subsequent*
// ResolveCredentials call for the same key; nothing currently re-resolves
// after the one-time boot-time call in embeddedauthserver.go. So a replica
// that receives an expired credential here keeps it for the rest of its
// process lifetime, failing cleanly with an upstream invalid_client/
// invalid_grant on every use until restart. Closing that gap needs
// revisiting credentials after boot, not another guard in this function —
// tracked in #6496.
//
// # TTL
//
// When creds.ClientSecretExpiresAt is non-zero (the upstream advertised an
// RFC 7591 §3.2.1 client_secret_expires_at), the entry is stored with a Redis
// TTL derived from time.Until(ClientSecretExpiresAt) so the row evicts before
// the upstream rejects the secret at the token endpoint. When zero (RFC 7591
// "never"), TTL=0 is used and the entry is long-lived.
//
// If ClientSecretExpiresAt is already in the past at call time, the entry is
// written with the bounded TTL pastExpiryDCRTTL (1 second) rather than rejected
// or stored long-lived. This keeps the store's "already-expired secret" window
// narrow even if the resolver never re-reads the row, and matches the
// fail-loud-but-tolerant posture: the caller's expiry timestamp round-trips so
// a downstream reader can still observe it and trigger re-registration.
//
// Validation is delegated to ValidateDCRCredentialsForStore so the rejection
// set stays in sync with MemoryStorage and any future backend.
func (s *RedisStorage) StoreDCRCredentialsIfAbsent(
	ctx context.Context,
	creds *storage.DCRCredentials,
) (*storage.DCRCredentials, error) {
	if err := storage.ValidateDCRCredentialsForStore(creds); err != nil {
		return nil, err
	}

	key := redisDCRKey(s.keyPrefix, creds.Key)

	data, ttl, err := marshalDCRCredentialsForStore(creds)
	if err != nil {
		return nil, err
	}

	// result is set by txFn on every non-error path: either to creds (a
	// successful claim) or to the decoded existing row (a live winner
	// already present). It must not be read until s.client.Watch returns nil.
	var result *storage.DCRCredentials
	txFn := func(tx *redis.Tx) error {
		var txErr error
		result, txErr = dcrClaimOrReturnWinner(ctx, tx, key, data, ttl, creds)
		return txErr
	}

	// Retry bound mirrors ReconcileConfiguredClient's maxConfiguredClientReconcileRetries:
	// go-redis does not retry Watch internally, so a concurrent writer to the
	// watched key aborts EXEC with redis.TxFailedErr, which must be retried
	// here for the race this method exists to close to resolve on its own.
	var watchErr error
	for attempt := 0; attempt < maxDCRClaimRetries; attempt++ {
		watchErr = s.client.Watch(ctx, txFn, key)
		if watchErr == nil {
			return result, nil
		}
		if !errors.Is(watchErr, redis.TxFailedErr) {
			return nil, fmt.Errorf("failed to store dcr credentials: %w", watchErr)
		}
	}
	return nil, fmt.Errorf("failed to claim dcr credentials after %d attempts: %w", maxDCRClaimRetries, watchErr)
}

// marshalDCRCredentialsForStore serializes creds to its Redis wire form and
// derives the TTL to store it with. Split out of StoreDCRCredentialsIfAbsent
// purely to keep that method's cyclomatic complexity down; it has no
// transaction-retry concerns of its own.
//
// Derive Redis TTL from ClientSecretExpiresAt:
//   - Zero (unset)  -> TTL=0 (no expiration) per RFC 7591 §3.2.1 "never".
//   - Future expiry -> TTL = time.Until(expiry).
//   - Past expiry   -> TTL = pastExpiryDCRTTL (bounded eviction window).
//
// See StoreDCRCredentialsIfAbsent's docstring for the past-expiry rationale.
func marshalDCRCredentialsForStore(creds *storage.DCRCredentials) ([]byte, time.Duration, error) {
	stored := newStoredDCRCredentials(creds)

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return nil, 0, fmt.Errorf("failed to marshal dcr credentials: %w", err)
	}

	ttl := time.Duration(0)
	if !creds.ClientSecretExpiresAt.IsZero() {
		if until := time.Until(creds.ClientSecretExpiresAt); until > 0 {
			ttl = until
		} else {
			ttl = pastExpiryDCRTTL
		}
	}
	return data, ttl, nil
}

// dcrClaimOrReturnWinner runs the read-check-write body of
// StoreDCRCredentialsIfAbsent's WATCH transaction: an absent row, or an
// existing row that is expired while creds is fresher, is claimed with
// (data, ttl) inside MULTI; a live existing row — or one that is expired but
// no fresher than creds — is decoded and returned as-is, with no write. See
// StoreDCRCredentialsIfAbsent's "Expired existing rows" doc section for why.
// Split out purely to keep StoreDCRCredentialsIfAbsent's cyclomatic
// complexity down.
func dcrClaimOrReturnWinner(
	ctx context.Context, tx *redis.Tx, key string, data []byte, ttl time.Duration, creds *storage.DCRCredentials,
) (*storage.DCRCredentials, error) {
	claim := func() error {
		_, err := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, data, ttl)
			return nil
		})
		return err
	}

	existingData, getErr := tx.Get(ctx, key).Bytes()
	if errors.Is(getErr, redis.Nil) {
		if err := claim(); err != nil {
			return nil, err
		}
		return creds, nil
	}
	if getErr != nil {
		return nil, fmt.Errorf("failed to get existing dcr credentials: %w", getErr)
	}

	var existingStored storedDCRCredentials
	if unmarshalErr := json.Unmarshal(existingData, &existingStored); unmarshalErr != nil {
		return nil, fmt.Errorf("failed to unmarshal existing dcr credentials: %w", unmarshalErr)
	}
	existing := existingStored.toDCRCredentials()

	expired := !existing.ClientSecretExpiresAt.IsZero() && time.Now().After(existing.ClientSecretExpiresAt)
	if !expired {
		return existing, nil
	}

	// The existing row is expired. Only overwrite it when the incoming
	// credentials are actually fresher — a genuine new registration
	// reclaiming a dead slot. If the incoming credentials are ALSO already
	// expired (the startup-reconciliation case: many replicas independently
	// re-resolving a dead upstream registration all mint equally-stale
	// credentials), overwriting gains nothing and, under contention, every
	// concurrent claimant would keep re-observing an expired row and
	// re-entering this write path, burning through maxDCRClaimRetries
	// instead of converging. Returning the stable existing row lets every
	// claimant converge without a write, matching the "genuinely absent"
	// case's self-limiting behaviour.
	incomingExpired := !creds.ClientSecretExpiresAt.IsZero() && time.Now().After(creds.ClientSecretExpiresAt)
	if incomingExpired {
		return existing, nil
	}

	// The existing row is provably expired: treat it as absent and overwrite
	// it, matching MemoryStorage's semantics. WATCH still protects this — see
	// StoreDCRCredentialsIfAbsent's "Expired existing rows" doc section.
	if err := claim(); err != nil {
		return nil, err
	}
	return creds, nil
}

// UpdateDCRCredentialsIfPresent replaces the row at creds.Key with creds using
// a single Redis SET with the XX flag, returning ErrNotFound (wrapped) when no
// row physically exists at the key. It never creates: XX makes Redis itself
// refuse the write when the key is absent, so an update racing a concurrent
// delete or TTL eviction fails with ErrNotFound rather than silently
// re-creating the row.
//
// The write needs no WATCH/MULTI (unlike StoreDCRCredentialsIfAbsent, which
// must read the existing row to decide whether it may claim the slot). Nothing
// here depends on the old value: only the key's bare existence gates the
// write, and SET XX evaluates that existence and performs the write in one
// atomic server-side step. There is therefore no read-check-write window to
// guard, no lost-update race, and no possibility of redis.TxFailedErr.
//
// # Presence is physical, not liveness
//
// Unlike StoreDCRCredentialsIfAbsent, this does not treat an expired existing
// row as absent — any row whose key still exists is updatable, including one
// whose ClientSecretExpiresAt has passed but whose Redis key has not yet
// self-evicted. See the DCRCredentialStore interface docs for why Update gates
// on physical presence: it exists so a decorator can rewrite a row it just read
// via GetDCRCredentials, which itself does not filter on expiry.
//
// # TTL
//
// The rewritten row's TTL is derived from the incoming creds by
// marshalDCRCredentialsForStore, identically to StoreDCRCredentialsIfAbsent: a
// future ClientSecretExpiresAt sets that TTL, a zero value clears it (the row
// becomes long-lived, since a SET without KEEPTTL discards any existing TTL),
// and a past value uses the bounded pastExpiryDCRTTL. An update can therefore
// extend, shorten, or clear the row's TTL exactly as an initial store would.
//
// Validation is delegated to ValidateDCRCredentialsForStore so the rejection
// set stays in sync with MemoryStorage and any future backend.
func (s *RedisStorage) UpdateDCRCredentialsIfPresent(
	ctx context.Context,
	creds *storage.DCRCredentials,
) (*storage.DCRCredentials, error) {
	if err := storage.ValidateDCRCredentialsForStore(creds); err != nil {
		return nil, err
	}

	key := redisDCRKey(s.keyPrefix, creds.Key)

	data, ttl, err := marshalDCRCredentialsForStore(creds)
	if err != nil {
		return nil, err
	}

	// Mode XX: write only if the key already exists. Redis replies nil when it
	// does not, which go-redis surfaces as redis.Nil.
	err = s.client.SetArgs(ctx, key, data, redis.SetArgs{Mode: "XX", TTL: ttl}).Err()
	if errors.Is(err, redis.Nil) {
		return nil, storage.NotFoundRFC6749Error("DCR credentials not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to update dcr credentials: %w", err)
	}

	return storage.CloneDCRCredentials(creds), nil
}

// UpdateDCRCredentialsIfUnchanged replaces the row at creds.Key with creds
// only when the stored row still equals expected, returning ErrNotFound
// (wrapped) when no row exists and ErrDCRCredentialsChanged when it differs.
//
// The compare and the write run in a WATCH/MULTI transaction on the single
// row key — the same pattern StoreDCRCredentialsIfAbsent uses — so the
// operation is atomic against concurrent writers and valid in standalone,
// Sentinel and Cluster modes alike (one key means one hash slot). If another
// writer touches the key between the GET and EXEC, EXEC aborts with
// redis.TxFailedErr and the read-compare-write is retried, up to
// maxDCRClaimRetries; the retry re-reads the row and so normally resolves to
// ErrDCRCredentialsChanged. If every attempt aborts, a generic error is
// returned and nothing was written by this call.
//
// The comparison is between decoded stored forms (expected is normalised via
// newStoredDCRCredentials, and storedDCRCredentials holds only strings and
// int64s, so == compares every field by value), not raw JSON bytes, so it is unaffected by field
// ordering or by a row written by an older encoder, and a value obtained from
// GetDCRCredentials always matches the row it was read from despite the
// one-second time precision of the stored form.
//
// Presence and TTL handling are identical to UpdateDCRCredentialsIfPresent:
// an expired-but-present row is updatable, and the rewritten row's TTL is
// derived from creds by marshalDCRCredentialsForStore. The write uses SET XX
// for parity with that method, although WATCH already guarantees the key
// still exists at EXEC.
func (s *RedisStorage) UpdateDCRCredentialsIfUnchanged(
	ctx context.Context, creds, expected *storage.DCRCredentials,
) (*storage.DCRCredentials, error) {
	if err := storage.ValidateDCRCompareAndSet(creds, expected); err != nil {
		return nil, err
	}

	key := redisDCRKey(s.keyPrefix, creds.Key)

	data, ttl, err := marshalDCRCredentialsForStore(creds)
	if err != nil {
		return nil, err
	}
	want := newStoredDCRCredentials(expected)

	txFn := func(tx *redis.Tx) error {
		existingData, getErr := tx.Get(ctx, key).Bytes()
		if errors.Is(getErr, redis.Nil) {
			return storage.NotFoundRFC6749Error("DCR credentials not found")
		}
		if getErr != nil {
			return fmt.Errorf("failed to get existing dcr credentials: %w", getErr)
		}

		var existing storedDCRCredentials
		if unmarshalErr := json.Unmarshal(existingData, &existing); unmarshalErr != nil {
			return fmt.Errorf("failed to unmarshal existing dcr credentials: %w", unmarshalErr)
		}
		if existing != want {
			return storage.ErrDCRCredentialsChanged
		}

		_, pipeErr := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.SetArgs(ctx, key, data, redis.SetArgs{Mode: "XX", TTL: ttl})
			return nil
		})
		return pipeErr
	}

	var watchErr error
	for attempt := 0; attempt < maxDCRClaimRetries; attempt++ {
		watchErr = s.client.Watch(ctx, txFn, key)
		if watchErr == nil {
			return storage.CloneDCRCredentials(creds), nil
		}
		if errors.Is(watchErr, storage.ErrNotFound) || errors.Is(watchErr, storage.ErrDCRCredentialsChanged) {
			return nil, watchErr
		}
		if !errors.Is(watchErr, redis.TxFailedErr) {
			return nil, fmt.Errorf("failed to compare-and-set dcr credentials: %w", watchErr)
		}
	}
	return nil, fmt.Errorf("failed to compare-and-set dcr credentials after %d attempts: %w", maxDCRClaimRetries, watchErr)
}

// GetDCRCredentials retrieves the credentials previously persisted under key.
// Returns ErrNotFound (wrapped) when no entry exists. The returned value is a
// fresh struct decoded from JSON, which acts as a defensive copy.
//
// An unpopulated key (empty Issuer, UpstreamID, RedirectURI, or ScopesHash) cannot match
// any stored row because StoreDCRCredentialsIfAbsent rejects such keys, so a Get
// against one is a normal miss — ErrNotFound — matching
// MemoryStorage.GetDCRCredentials and the DCRCredentialStore interface contract.
func (s *RedisStorage) GetDCRCredentials(ctx context.Context, key dcrkey.Key) (*storage.DCRCredentials, error) {
	redisKey := redisDCRKey(s.keyPrefix, key)
	data, err := s.client.Get(ctx, redisKey).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("DCR credentials not found")
		}
		return nil, fmt.Errorf("failed to get dcr credentials: %w", err)
	}

	var stored storedDCRCredentials
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal dcr credentials: %w", err)
	}

	return stored.toDCRCredentials(), nil
}

// -----------------------
// Pending Authorization Storage
// -----------------------

// storedConnectTarget is the serialized form of ConnectTarget, which is public
// API and carries no JSON tags.
type storedConnectTarget struct {
	Provider string `json:"provider"`
}

func newStoredConnectTarget(c *storage.ConnectTarget) *storedConnectTarget {
	if c == nil {
		return nil
	}
	return &storedConnectTarget{Provider: c.Provider}
}

func (c *storedConnectTarget) target() *storage.ConnectTarget {
	if c == nil {
		return nil
	}
	return &storage.ConnectTarget{Provider: c.Provider}
}

// storedPendingAuthorization is a serializable wrapper for PendingAuthorization.
type storedPendingAuthorization struct {
	ClientID                string                  `json:"client_id"`
	RedirectURI             string                  `json:"redirect_uri"`
	State                   string                  `json:"state"`
	PKCEChallenge           string                  `json:"pkce_challenge"`
	PKCEMethod              string                  `json:"pkce_method"`
	Scopes                  []string                `json:"scopes"`
	Resource                string                  `json:"resource,omitempty"`
	ConsentStage            string                  `json:"consent_stage,omitempty"`
	RememberConsent         bool                    `json:"remember_consent,omitempty"`
	FirstProviderSubject    string                  `json:"first_provider_subject,omitempty"`
	ExpectedUserID          string                  `json:"expected_user_id,omitempty"`
	ExpectedProviderSubject string                  `json:"expected_provider_subject,omitempty"`
	ConsentSessionDigest    string                  `json:"consent_session_digest,omitempty"`
	InternalState           string                  `json:"internal_state"`
	UpstreamPKCEVerifier    string                  `json:"upstream_pkce_verifier"`
	UpstreamNonce           string                  `json:"upstream_nonce"`
	BrowserBindingHash      string                  `json:"browser_binding_hash,omitempty"`
	UpstreamProviderName    string                  `json:"upstream_provider_name,omitempty"`
	SessionID               string                  `json:"session_id,omitempty"`
	ResolvedUserID          string                  `json:"resolved_user_id,omitempty"`
	ResolvedUserName        string                  `json:"resolved_user_name,omitempty"`
	ResolvedUserEmail       string                  `json:"resolved_user_email,omitempty"`
	VerifiedUpstream        session.UpstreamSubject `json:"verified_upstream,omitzero"`
	SingleLeg               bool                    `json:"single_leg,omitempty"`
	Connect                 *storedConnectTarget    `json:"connect,omitempty"`
	ChainUpstreams          []string                `json:"chain_upstreams,omitempty"`
	SkippedUpstreams        []string                `json:"skipped_upstreams,omitempty"`
	CreatedAt               int64                   `json:"created_at"`
	CreatedAtNano           int64                   `json:"created_at_nano,omitempty"`
}

// StorePendingAuthorization stores a pending authorization request.
func (s *RedisStorage) StorePendingAuthorization(ctx context.Context, state string, pending *storage.PendingAuthorization) error {
	if state == "" {
		return oauth2.ErrInvalidRequest.WithHint("state cannot be empty")
	}
	if pending == nil {
		return oauth2.ErrInvalidRequest.WithHint("pending authorization cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypePending, state)

	stored := storedPendingAuthorization{
		ClientID:                pending.ClientID,
		RedirectURI:             pending.RedirectURI,
		State:                   pending.State,
		PKCEChallenge:           pending.PKCEChallenge,
		PKCEMethod:              pending.PKCEMethod,
		Scopes:                  slices.Clone(pending.Scopes),
		Resource:                pending.Resource,
		ConsentStage:            pending.ConsentStage,
		RememberConsent:         pending.RememberConsent,
		FirstProviderSubject:    pending.FirstProviderSubject,
		ExpectedUserID:          pending.ExpectedUserID,
		ExpectedProviderSubject: pending.ExpectedProviderSubject,
		ConsentSessionDigest:    pending.ConsentSessionDigest,
		InternalState:           pending.InternalState,
		UpstreamPKCEVerifier:    pending.UpstreamPKCEVerifier,
		UpstreamNonce:           pending.UpstreamNonce,
		BrowserBindingHash:      pending.BrowserBindingHash,
		UpstreamProviderName:    pending.UpstreamProviderName,
		SessionID:               pending.SessionID,
		ResolvedUserID:          pending.ResolvedUserID,
		ResolvedUserName:        pending.ResolvedUserName,
		ResolvedUserEmail:       pending.ResolvedUserEmail,
		VerifiedUpstream:        pending.VerifiedUpstream,
		SingleLeg:               pending.SingleLeg,
		Connect:                 newStoredConnectTarget(pending.Connect),
		ChainUpstreams:          slices.Clone(pending.ChainUpstreams),
		SkippedUpstreams:        slices.Clone(pending.SkippedUpstreams),
		CreatedAt:               pending.CreatedAt.Unix(),
		CreatedAtNano:           pending.CreatedAt.UnixNano(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal pending authorization: %w", err)
	}

	ttl := time.Until(pending.CreatedAt.Add(storage.DefaultPendingAuthorizationTTL))
	if ttl <= 0 {
		return storage.ErrExpired
	}
	return s.client.Set(ctx, key, data, ttl).Err()
}

// LoadPendingAuthorization retrieves a pending authorization by internal state.
func (s *RedisStorage) LoadPendingAuthorization(ctx context.Context, state string) (*storage.PendingAuthorization, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypePending, state)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Pending authorization not found")
		}
		return nil, fmt.Errorf("failed to get pending authorization: %w", err)
	}

	var stored storedPendingAuthorization
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending authorization: %w", err)
	}

	createdAt := time.Unix(stored.CreatedAt, 0)
	if stored.CreatedAtNano != 0 {
		createdAt = time.Unix(0, stored.CreatedAtNano)
	}

	// Check if expired (TTL should handle this, but double-check)
	if !createdAt.Add(storage.DefaultPendingAuthorizationTTL).After(time.Now()) {
		return nil, storage.ErrExpired
	}

	return &storage.PendingAuthorization{
		ClientID:                stored.ClientID,
		RedirectURI:             stored.RedirectURI,
		State:                   stored.State,
		PKCEChallenge:           stored.PKCEChallenge,
		PKCEMethod:              stored.PKCEMethod,
		Scopes:                  slices.Clone(stored.Scopes),
		Resource:                stored.Resource,
		ConsentStage:            stored.ConsentStage,
		RememberConsent:         stored.RememberConsent,
		FirstProviderSubject:    stored.FirstProviderSubject,
		ExpectedUserID:          stored.ExpectedUserID,
		ExpectedProviderSubject: stored.ExpectedProviderSubject,
		ConsentSessionDigest:    stored.ConsentSessionDigest,
		InternalState:           stored.InternalState,
		UpstreamPKCEVerifier:    stored.UpstreamPKCEVerifier,
		UpstreamNonce:           stored.UpstreamNonce,
		BrowserBindingHash:      stored.BrowserBindingHash,
		UpstreamProviderName:    stored.UpstreamProviderName,
		SessionID:               stored.SessionID,
		ResolvedUserID:          stored.ResolvedUserID,
		ResolvedUserName:        stored.ResolvedUserName,
		ResolvedUserEmail:       stored.ResolvedUserEmail,
		VerifiedUpstream:        stored.VerifiedUpstream,
		SingleLeg:               stored.SingleLeg,
		Connect:                 stored.Connect.target(),
		ChainUpstreams:          slices.Clone(stored.ChainUpstreams),
		SkippedUpstreams:        slices.Clone(stored.SkippedUpstreams),
		CreatedAt:               createdAt,
	}, nil
}

// DeletePendingAuthorization removes a pending authorization.
func (s *RedisStorage) DeletePendingAuthorization(ctx context.Context, state string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypePending, state)

	result, err := s.client.Del(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to delete pending authorization: %w", err)
	}
	if result == 0 {
		return storage.NotFoundRFC6749Error("Pending authorization not found")
	}

	return nil
}

// -----------------------
// Pending Device Login Storage
// -----------------------

// storedPendingDeviceLogin is a serializable wrapper for PendingDeviceLogin.
type storedPendingDeviceLogin struct {
	DeviceCode           string `json:"device_code"`
	UserCode             string `json:"user_code"`
	UpstreamPKCEVerifier string `json:"upstream_pkce_verifier"`
	UpstreamNonce        string `json:"upstream_nonce"`
	BrowserBindingHash   string `json:"browser_binding_hash,omitempty"`
	UpstreamProviderName string `json:"upstream_provider_name,omitempty"`
	CreatedAt            int64  `json:"created_at"`
}

// StorePendingDeviceLogin stores a pending device-flow verification-page login.
func (s *RedisStorage) StorePendingDeviceLogin(ctx context.Context, state string, pending *storage.PendingDeviceLogin) error {
	if state == "" {
		return oauth2.ErrInvalidRequest.WithHint("state cannot be empty")
	}
	if pending == nil {
		return oauth2.ErrInvalidRequest.WithHint("pending device login cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceLogin, state)

	stored := storedPendingDeviceLogin{
		DeviceCode:           pending.DeviceCode,
		UserCode:             pending.UserCode,
		UpstreamPKCEVerifier: pending.UpstreamPKCEVerifier,
		UpstreamNonce:        pending.UpstreamNonce,
		BrowserBindingHash:   pending.BrowserBindingHash,
		UpstreamProviderName: pending.UpstreamProviderName,
		CreatedAt:            pending.CreatedAt.Unix(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal pending device login: %w", err)
	}

	return s.client.Set(ctx, key, data, storage.DefaultDeviceLoginTTL).Err()
}

// LoadPendingDeviceLogin retrieves a pending device login by state.
func (s *RedisStorage) LoadPendingDeviceLogin(ctx context.Context, state string) (*storage.PendingDeviceLogin, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceLogin, state)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Pending device login not found")
		}
		return nil, fmt.Errorf("failed to get pending device login: %w", err)
	}

	var stored storedPendingDeviceLogin
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending device login: %w", err)
	}

	createdAt := time.Unix(stored.CreatedAt, 0)
	if time.Since(createdAt) > storage.DefaultDeviceLoginTTL {
		return nil, storage.ErrExpired
	}

	return &storage.PendingDeviceLogin{
		DeviceCode:           stored.DeviceCode,
		UserCode:             stored.UserCode,
		UpstreamPKCEVerifier: stored.UpstreamPKCEVerifier,
		UpstreamNonce:        stored.UpstreamNonce,
		BrowserBindingHash:   stored.BrowserBindingHash,
		UpstreamProviderName: stored.UpstreamProviderName,
		CreatedAt:            createdAt,
	}, nil
}

// DeletePendingDeviceLogin removes a pending device login.
func (s *RedisStorage) DeletePendingDeviceLogin(ctx context.Context, state string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceLogin, state)

	result, err := s.client.Del(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to delete pending device login: %w", err)
	}
	if result == 0 {
		return storage.NotFoundRFC6749Error("Pending device login not found")
	}
	return nil
}

// -----------------------
// Pending Device Confirmation Storage
// -----------------------

// storedPendingDeviceConfirmation is a serializable wrapper for
// PendingDeviceConfirmation.
type storedPendingDeviceConfirmation struct {
	DeviceCode        string                  `json:"device_code"`
	UserCode          string                  `json:"user_code"`
	ResolvedUserID    string                  `json:"resolved_user_id,omitempty"`
	ResolvedUserName  string                  `json:"resolved_user_name,omitempty"`
	ResolvedUserEmail string                  `json:"resolved_user_email,omitempty"`
	VerifiedUpstream  session.UpstreamSubject `json:"verified_upstream,omitzero"`
	UpstreamTokens    *storedUpstreamTokens   `json:"upstream_tokens,omitempty"`
	Synthetic         bool                    `json:"synthetic,omitempty"`
	CreatedAt         int64                   `json:"created_at"`
}

// StorePendingDeviceConfirmation stores a pending device-flow confirmation,
// keyed by an opaque token. See PendingDeviceConfirmation's doc comment for
// why the resolved identity is addressed by token rather than round-tripped
// through the browser.
func (s *RedisStorage) StorePendingDeviceConfirmation(
	ctx context.Context, token string, pending *storage.PendingDeviceConfirmation,
) error {
	if token == "" {
		return oauth2.ErrInvalidRequest.WithHint("token cannot be empty")
	}
	if pending == nil {
		return oauth2.ErrInvalidRequest.WithHint("pending device confirmation cannot be nil")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceConfirmation, token)

	stored := storedPendingDeviceConfirmation{
		DeviceCode:        pending.DeviceCode,
		UserCode:          pending.UserCode,
		ResolvedUserID:    pending.ResolvedUserID,
		ResolvedUserName:  pending.ResolvedUserName,
		ResolvedUserEmail: pending.ResolvedUserEmail,
		VerifiedUpstream:  pending.VerifiedUpstream,
		UpstreamTokens:    newStoredUpstreamTokens(pending.UpstreamTokens),
		Synthetic:         pending.Synthetic,
		CreatedAt:         pending.CreatedAt.Unix(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal pending device confirmation: %w", err)
	}

	return s.client.Set(ctx, key, data, storage.DefaultDeviceLoginTTL).Err()
}

// LoadPendingDeviceConfirmation retrieves a pending device confirmation by token.
func (s *RedisStorage) LoadPendingDeviceConfirmation(
	ctx context.Context, token string,
) (*storage.PendingDeviceConfirmation, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceConfirmation, token)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.NotFoundRFC6749Error("Pending device confirmation not found")
		}
		return nil, fmt.Errorf("failed to get pending device confirmation: %w", err)
	}

	var stored storedPendingDeviceConfirmation
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal pending device confirmation: %w", err)
	}

	createdAt := time.Unix(stored.CreatedAt, 0)
	if time.Since(createdAt) > storage.DefaultDeviceLoginTTL {
		return nil, storage.ErrExpired
	}

	var upstreamTokens *storage.UpstreamTokens
	if stored.UpstreamTokens != nil {
		upstreamTokens = stored.UpstreamTokens.toUpstreamTokens()
	}

	return &storage.PendingDeviceConfirmation{
		DeviceCode:        stored.DeviceCode,
		UserCode:          stored.UserCode,
		ResolvedUserID:    stored.ResolvedUserID,
		ResolvedUserName:  stored.ResolvedUserName,
		ResolvedUserEmail: stored.ResolvedUserEmail,
		VerifiedUpstream:  stored.VerifiedUpstream,
		UpstreamTokens:    upstreamTokens,
		Synthetic:         stored.Synthetic,
		CreatedAt:         createdAt,
	}, nil
}

// DeletePendingDeviceConfirmation removes a pending device confirmation.
func (s *RedisStorage) DeletePendingDeviceConfirmation(ctx context.Context, token string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypePendingDeviceConfirmation, token)

	result, err := s.client.Del(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to delete pending device confirmation: %w", err)
	}
	if result == 0 {
		return storage.NotFoundRFC6749Error("Pending device confirmation not found")
	}
	return nil
}

// -----------------------
// Device Code Storage
// -----------------------

// storedDeviceRequest is a serializable wrapper for DeviceRequest.
// LastPolledAtNano is stored at nanosecond precision (unlike CreatedAt's
// epoch-seconds), because enforcePollInterval in deviceflow/handler.go
// compares it against MinInterval and a poll landing fractionally under the
// required interval must not appear to have waited long enough merely due to
// storage rounding -- see deviceTimeToUnixNano / deviceUnixNanoToTime.
type storedDeviceRequest struct {
	DeviceCode        string                      `json:"device_code"`
	UserCode          string                      `json:"user_code"`
	ClientID          string                      `json:"client_id"`
	Scopes            []string                    `json:"scopes"`
	Audience          []string                    `json:"audience,omitempty"`
	Status            storage.DeviceRequestStatus `json:"status"`
	IntervalSeconds   int64                       `json:"interval_seconds,omitempty"`
	LastPolledAtNano  int64                       `json:"last_polled_at_nano,omitempty"`
	ResolvedUserID    string                      `json:"resolved_user_id,omitempty"`
	ResolvedUserName  string                      `json:"resolved_user_name,omitempty"`
	ResolvedUserEmail string                      `json:"resolved_user_email,omitempty"`
	VerifiedUpstream  session.UpstreamSubject     `json:"verified_upstream,omitzero"`
	SessionID         string                      `json:"session_id,omitempty"`
	CreatedAt         int64                       `json:"created_at"`
}

// deviceTimeToUnixNano converts t to epoch nanoseconds for JSON storage, using 0 to
// mean the zero time.Time so a never-polled request round-trips through
// LastPolledAt's IsZero() check rather than colliding with the Unix epoch.
func deviceTimeToUnixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// deviceUnixNanoToTime is the inverse of deviceTimeToUnixNano.
func deviceUnixNanoToTime(unixNano int64) time.Time {
	if unixNano == 0 {
		return time.Time{}
	}
	return time.Unix(0, unixNano)
}

// toDeviceRequest converts the wire representation back to a DeviceRequest,
// cloning slice fields so the caller cannot mutate this storage's JSON-decoded
// backing arrays.
func (stored *storedDeviceRequest) toDeviceRequest() *storage.DeviceRequest {
	return &storage.DeviceRequest{
		DeviceCode:        stored.DeviceCode,
		UserCode:          stored.UserCode,
		ClientID:          stored.ClientID,
		Scopes:            slices.Clone(stored.Scopes),
		Audience:          slices.Clone(stored.Audience),
		Status:            stored.Status,
		Interval:          time.Duration(stored.IntervalSeconds) * time.Second,
		LastPolledAt:      deviceUnixNanoToTime(stored.LastPolledAtNano),
		ResolvedUserID:    stored.ResolvedUserID,
		ResolvedUserName:  stored.ResolvedUserName,
		ResolvedUserEmail: stored.ResolvedUserEmail,
		VerifiedUpstream:  stored.VerifiedUpstream,
		SessionID:         stored.SessionID,
		CreatedAt:         time.Unix(stored.CreatedAt, 0),
	}
}

// StoreDeviceRequest stores a new pending device request, indexed by both
// DeviceCode and UserCode.
//
// Both keys are created with SETNX inside a single Redis transaction, so a
// concurrent double-store cannot silently overwrite either index. Because
// MULTI/EXEC applies each queued command unconditionally (there is no
// short-circuit between them), the two SETNX calls can succeed and fail
// independently; when exactly one did, the successful key is deleted so no
// half-written pair is ever left behind.
func (s *RedisStorage) StoreDeviceRequest(ctx context.Context, device *storage.DeviceRequest) error {
	if device == nil {
		return oauth2.ErrInvalidRequest.WithHint("device request cannot be nil")
	}
	if device.DeviceCode == "" {
		return oauth2.ErrInvalidRequest.WithHint("device code cannot be empty")
	}
	if device.UserCode == "" {
		return oauth2.ErrInvalidRequest.WithHint("user code cannot be empty")
	}
	if device.Status != storage.DeviceRequestStatusPending {
		return oauth2.ErrInvalidRequest.WithHint("device request must be created with pending status")
	}

	deviceKey := redisKey(s.keyPrefix, storage.KeyTypeDeviceCode, device.DeviceCode)
	userCodeKey := redisKey(s.keyPrefix, storage.KeyTypeDeviceUserCode, device.UserCode)

	stored := storedDeviceRequest{
		DeviceCode:        device.DeviceCode,
		UserCode:          device.UserCode,
		ClientID:          device.ClientID,
		Scopes:            slices.Clone(device.Scopes),
		Audience:          slices.Clone(device.Audience),
		Status:            device.Status,
		IntervalSeconds:   int64(device.Interval / time.Second),
		LastPolledAtNano:  deviceTimeToUnixNano(device.LastPolledAt),
		ResolvedUserID:    device.ResolvedUserID,
		ResolvedUserName:  device.ResolvedUserName,
		ResolvedUserEmail: device.ResolvedUserEmail,
		VerifiedUpstream:  device.VerifiedUpstream,
		SessionID:         device.SessionID,
		CreatedAt:         device.CreatedAt.Unix(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal device request: %w", err)
	}

	pipe := s.client.TxPipeline()
	deviceCmd := pipe.SetNX(ctx, deviceKey, data, storage.DefaultDeviceRequestTTL)
	userCodeCmd := pipe.SetNX(ctx, userCodeKey, device.DeviceCode, storage.DefaultDeviceRequestTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to store device request: %w", err)
	}

	deviceCreated, userCodeCreated := deviceCmd.Val(), userCodeCmd.Val()
	if deviceCreated && userCodeCreated {
		return nil
	}
	if deviceCreated {
		warnOnCleanupErr(s.client.Del(ctx, deviceKey).Err(), "StoreDeviceRequest cleanup", deviceKey)
		return fmt.Errorf("%w: user code %q", storage.ErrAlreadyExists, device.UserCode)
	}
	if userCodeCreated {
		warnOnCleanupErr(s.client.Del(ctx, userCodeKey).Err(), "StoreDeviceRequest cleanup", userCodeKey)
	}
	return fmt.Errorf("%w: device code %q", storage.ErrAlreadyExists, device.DeviceCode)
}

// getDeviceRequestByDeviceCode is the shared get+unmarshal+expiry-check logic
// used by both LoadDeviceRequestByDeviceCode and LoadDeviceRequestByUserCode
// (once the latter has resolved its device_code via the secondary index).
func (s *RedisStorage) getDeviceRequestByDeviceCode(ctx context.Context, deviceCode string) (*storage.DeviceRequest, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypeDeviceCode, deviceCode)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("%w: device request not found", storage.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to get device request: %w", err)
	}

	var stored storedDeviceRequest
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device request: %w", err)
	}

	// Check if expired (TTL should handle this, but double-check).
	if time.Since(time.Unix(stored.CreatedAt, 0)) > storage.DefaultDeviceRequestTTL {
		return nil, storage.ErrExpired
	}

	return stored.toDeviceRequest(), nil
}

// LoadDeviceRequestByDeviceCode retrieves a device request by its device_code.
func (s *RedisStorage) LoadDeviceRequestByDeviceCode(ctx context.Context, deviceCode string) (*storage.DeviceRequest, error) {
	return s.getDeviceRequestByDeviceCode(ctx, deviceCode)
}

// LoadDeviceRequestByUserCode retrieves a device request by its user_code,
// for the verification page.
func (s *RedisStorage) LoadDeviceRequestByUserCode(ctx context.Context, userCode string) (*storage.DeviceRequest, error) {
	userCodeKey := redisKey(s.keyPrefix, storage.KeyTypeDeviceUserCode, userCode)

	deviceCode, err := s.client.Get(ctx, userCodeKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("%w: device request not found", storage.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to get device request user_code index: %w", err)
	}

	return s.getDeviceRequestByDeviceCode(ctx, deviceCode)
}

// updateDeviceRequest performs a read-modify-write on the device_code record
// identified by deviceCode: it loads the current record, applies mutate, and
// writes it back with redis.KeepTTL so the record's remaining TTL is
// preserved. mutate returns an error (e.g. ErrInvalidState) to abort the
// write without touching the stored record.
//
// The read-modify-write runs inside a Redis WATCH/MULTI transaction,
// mirroring DeleteDeviceRequest: two concurrent callers racing the same
// device_code (e.g. a double-click authorize+deny, or two verification-page
// tabs) cannot both observe the pre-mutation status and both commit --
// whichever EXECs second aborts with redis.TxFailedErr and retries against
// the now-updated record, so mutate's pending-status check (or any other
// invariant it enforces) actually holds across the transition rather than
// being a TOCTOU check on a plain read-then-write. See
// maxConfiguredClientReconcileRetries for why the retry count is bounded.
func (s *RedisStorage) updateDeviceRequest(
	ctx context.Context, deviceCode string, mutate func(*storedDeviceRequest) error,
) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeDeviceCode, deviceCode)

	txFn := func(tx *redis.Tx) error {
		data, err := tx.Get(ctx, key).Bytes()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return fmt.Errorf("%w: device request not found", storage.ErrNotFound)
			}
			return fmt.Errorf("failed to get device request: %w", err)
		}

		var stored storedDeviceRequest
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("failed to unmarshal device request: %w", err)
		}

		if time.Since(time.Unix(stored.CreatedAt, 0)) > storage.DefaultDeviceRequestTTL {
			return storage.ErrExpired
		}

		if err := mutate(&stored); err != nil {
			return err
		}

		updated, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
		if err != nil {
			return fmt.Errorf("failed to marshal device request: %w", err)
		}

		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, updated, redis.KeepTTL)
			return nil
		})
		return err
	}

	// Watch returns any non-TxFailedErr error from txFn (not-found, expired,
	// mutate's own validation error, marshal/get failures) immediately without
	// retrying, since a fresh GET would only reproduce it. Only a genuine
	// transaction conflict (another writer changed the watched key between our
	// GET and EXEC) is retried, up to maxConfiguredClientReconcileRetries.
	var watchErr error
	for attempt := 0; attempt < maxConfiguredClientReconcileRetries; attempt++ {
		watchErr = s.client.Watch(ctx, txFn, key)
		if !errors.Is(watchErr, redis.TxFailedErr) {
			return watchErr
		}
	}
	return fmt.Errorf("failed to update device request: %w", watchErr)
}

// MarkDeviceRequestAuthorized transitions a pending device request to
// authorized, attaching the resolved identity.
func (s *RedisStorage) MarkDeviceRequestAuthorized(
	ctx context.Context, deviceCode string, auth storage.DeviceAuthorization,
) error {
	return s.updateDeviceRequest(ctx, deviceCode, func(stored *storedDeviceRequest) error {
		if stored.Status != storage.DeviceRequestStatusPending {
			return fmt.Errorf("%w: device request is %q, not pending", storage.ErrInvalidState, stored.Status)
		}
		stored.Status = storage.DeviceRequestStatusAuthorized
		stored.ResolvedUserID = auth.UserID
		stored.ResolvedUserName = auth.UserName
		stored.ResolvedUserEmail = auth.UserEmail
		stored.VerifiedUpstream = auth.VerifiedUpstream
		stored.SessionID = auth.SessionID
		return nil
	})
}

// MarkDeviceRequestDenied transitions a pending device request to denied.
func (s *RedisStorage) MarkDeviceRequestDenied(ctx context.Context, deviceCode string) error {
	return s.updateDeviceRequest(ctx, deviceCode, func(stored *storedDeviceRequest) error {
		if stored.Status != storage.DeviceRequestStatusPending {
			return fmt.Errorf("%w: device request is %q, not pending", storage.ErrInvalidState, stored.Status)
		}
		stored.Status = storage.DeviceRequestStatusDenied
		return nil
	})
}

// UpdateDeviceRequestLastPolledAt records the time of the most recent poll.
func (s *RedisStorage) UpdateDeviceRequestLastPolledAt(ctx context.Context, deviceCode string, polledAt time.Time) error {
	return s.updateDeviceRequest(ctx, deviceCode, func(stored *storedDeviceRequest) error {
		stored.LastPolledAtNano = deviceTimeToUnixNano(polledAt)
		return nil
	})
}

// DeleteDeviceRequest removes a device request, e.g. once its token has been
// issued so the device_code cannot be redeemed twice. Both the canonical
// record and the user_code secondary index are deleted in one pipeline.
//
// The get-then-delete sequence runs inside a Redis WATCH/MULTI transaction,
// mirroring UpsertDCRIssuedClient: if another caller deletes (or otherwise
// modifies) the key between our GET and EXEC, EXEC aborts with
// redis.TxFailedErr. Retrying then re-runs the GET, which now observes
// redis.Nil and reports ErrNotFound to the loser -- so a second concurrent or
// replayed DeleteDeviceRequest for the same device_code can never also
// observe success, which is what made this method single-use. See
// maxConfiguredClientReconcileRetries for why the retry count is bounded.
func (s *RedisStorage) DeleteDeviceRequest(ctx context.Context, deviceCode string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeDeviceCode, deviceCode)

	txFn := func(tx *redis.Tx) error {
		data, err := tx.Get(ctx, key).Bytes()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return fmt.Errorf("%w: device request not found", storage.ErrNotFound)
			}
			return fmt.Errorf("failed to get device request: %w", err)
		}

		var stored storedDeviceRequest
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("failed to unmarshal device request: %w", err)
		}

		userCodeKey := redisKey(s.keyPrefix, storage.KeyTypeDeviceUserCode, stored.UserCode)

		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Del(ctx, key)
			pipe.Del(ctx, userCodeKey)
			return nil
		})
		return err
	}

	// Watch returns any non-TxFailedErr error from txFn (not-found, get/unmarshal
	// failures) immediately without retrying, since a fresh GET would only
	// reproduce it. Only a genuine transaction conflict (another caller deleted
	// or modified the watched key between our GET and EXEC) is retried, up to
	// maxConfiguredClientReconcileRetries -- at which point the retry re-runs
	// the GET, which now observes redis.Nil and reports ErrNotFound to the
	// loser, so a second concurrent or replayed delete can never also observe
	// success.
	var watchErr error
	for attempt := 0; attempt < maxConfiguredClientReconcileRetries; attempt++ {
		watchErr = s.client.Watch(ctx, txFn, key)
		if !errors.Is(watchErr, redis.TxFailedErr) {
			return watchErr
		}
	}
	return fmt.Errorf("failed to delete device request: %w", watchErr)
}

// -----------------------
// User Storage
// -----------------------

// storedUser is a serializable wrapper for User.
type storedUser struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// CreateUser creates a new user account.
func (s *RedisStorage) CreateUser(ctx context.Context, user *storage.User) error {
	if user == nil {
		return oauth2.ErrInvalidRequest.WithHint("user cannot be nil")
	}
	if user.ID == "" {
		return oauth2.ErrInvalidRequest.WithHint("user ID cannot be empty")
	}

	key := redisKey(s.keyPrefix, storage.KeyTypeUser, user.ID)

	stored := storedUser{
		ID:        user.ID,
		CreatedAt: user.CreatedAt.Unix(),
		UpdatedAt: user.UpdatedAt.Unix(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal user: %w", err)
	}

	// Use SetNX for atomic check-and-set to prevent race conditions.
	// Users don't expire (TTL=0).
	result, err := s.client.SetNX(ctx, key, data, 0).Result()
	if err != nil {
		return fmt.Errorf("failed to create user: %w", err)
	}
	if !result {
		return fmt.Errorf("%w: user already exists", storage.ErrAlreadyExists)
	}

	return nil
}

// GetUser retrieves a user by their internal ID.
func (s *RedisStorage) GetUser(ctx context.Context, id string) (*storage.User, error) {
	key := redisKey(s.keyPrefix, storage.KeyTypeUser, id)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("%w: user not found", storage.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	var stored storedUser
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal user: %w", err)
	}

	return &storage.User{
		ID:        stored.ID,
		CreatedAt: time.Unix(stored.CreatedAt, 0),
		UpdatedAt: time.Unix(stored.UpdatedAt, 0),
	}, nil
}

// DeleteUser removes a user account and all associated data.
func (s *RedisStorage) DeleteUser(ctx context.Context, id string) error {
	key := redisKey(s.keyPrefix, storage.KeyTypeUser, id)

	// Check if user exists
	exists, err := s.client.Exists(ctx, key).Result()
	if err != nil {
		return fmt.Errorf("failed to check user existence: %w", err)
	}
	if exists == 0 {
		return fmt.Errorf("%w: user not found", storage.ErrNotFound)
	}

	// Delete the user
	if err := s.client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	// Best-effort cascade deletion of associated data (see warnOnCleanupErr).
	// The user record is already deleted; orphaned keys will expire via TTL.
	// Provider identity rows are deleted only when they still belong to this
	// user, so a stale reverse-index entry left after a binding replacement
	// cannot delete another user's live identity link.
	userProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, id)
	providerKeys, err := s.client.SMembers(ctx, userProviderSetKey).Result()
	if err == nil {
		for _, providerKey := range providerKeys {
			warnOnCleanupErr(
				deleteProviderIdentityIfOwnedScript.Run(ctx, s.client, []string{providerKey}, id).Err(),
				"DeleteProviderIdentityIfOwned", providerKey,
			)
		}
		warnOnCleanupErr(s.client.Del(ctx, userProviderSetKey).Err(), "Del", userProviderSetKey)
	}

	// Delete associated upstream tokens
	userUpstreamSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserUpstream, id)
	upstreamKeys, err := s.client.SMembers(ctx, userUpstreamSetKey).Result()
	if err == nil {
		for _, upstreamKey := range upstreamKeys {
			warnOnCleanupErr(s.client.Del(ctx, upstreamKey).Err(), "Del", upstreamKey)
		}
		warnOnCleanupErr(s.client.Del(ctx, userUpstreamSetKey).Err(), "Del", userUpstreamSetKey)
	}

	return nil
}

// -----------------------
// Provider Identity Storage
// -----------------------

// storedProviderIdentity is a serializable wrapper for ProviderIdentity.
type storedProviderIdentity struct {
	UserID          string `json:"user_id"`
	ProviderID      string `json:"provider_id"`
	ProviderSubject string `json:"provider_subject"`
	Issuer          string `json:"issuer,omitempty"`
	SubjectClaim    string `json:"subject_claim,omitempty"`
	LinkedAt        int64  `json:"linked_at"`
	LastUsedAt      int64  `json:"last_used_at"`
}

// deleteProviderIdentityIfOwnedScript deletes a provider identity key only when
// its stored user_id still matches ARGV[1]. This protects a newly replaced row
// from being deleted if an older user's reverse-index set still references it.
// A row that cannot be decoded, or has no string user_id, is deleted: the keys
// come from the deleting user's own reverse-index set, and before bindings
// existed DeleteUser removed every such key unconditionally.
var deleteProviderIdentityIfOwnedScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
    return 0
end
local ok, decoded = pcall(cjson.decode, data)
if not ok or type(decoded) ~= 'table' or type(decoded.user_id) ~= 'string' then
    return redis.call('DEL', KEYS[1])
end
if decoded.user_id ~= ARGV[1] then
    return 0
end
return redis.call('DEL', KEYS[1])
`)

// compareAndSwapProviderIdentityScript atomically updates a provider identity
// row iff the replacement user exists, the row exists, and the stored
// (user_id, issuer, subject_claim) matches the caller's expectation.
//
// When expected user_id == replacement user_id (stamping an unstamped row), the
// script patches only issuer and subject_claim in the stored JSON so linked_at
// and last_used_at are preserved across concurrent UpdateProviderIdentityLastUsed
// calls.
//
// When expected user_id ~= replacement user_id (replacing a mismatched row), the
// script verifies the new user's reverse-lookup set type before writing, swaps
// the row, adds it to the new user's set (restoring the prior raw JSON on error),
// and removes it from the old user's set.
//
// Returns 1 on success, 0 on mismatch (ErrProviderIdentityChanged), -1 when the
// replacement user does not exist, and -2 when the identity row does not exist.
//
// Cluster slot invariant: KEYS[1]..KEYS[4] all derive from s.keyPrefix, whose
// `{ns:name}` hash tag puts them on the same slot.
var compareAndSwapProviderIdentityScript = redis.NewScript(`
local function strField(tbl, k)
    local v = tbl[k]
    if v == nil or (cjson.null ~= nil and v == cjson.null) then
        return '', true
    end
    if type(v) == 'string' then
        return v, true
    end
    return '', false
end

if redis.call('EXISTS', KEYS[3]) == 0 then
    return -1
end

local existing = redis.call('GET', KEYS[1])
if not existing then
    return -2
end

local ok, decoded = pcall(cjson.decode, existing)
if not ok or type(decoded) ~= 'table' then
    return redis.error_reply('ERR corrupt provider identity JSON')
end

local curUser, okUser = strField(decoded, 'user_id')
local curIssuer, okIssuer = strField(decoded, 'issuer')
local curClaim, okClaim = strField(decoded, 'subject_claim')
if not okUser or not okIssuer or not okClaim then
    return redis.error_reply('ERR corrupt provider identity field type')
end

if curUser ~= ARGV[1] or curIssuer ~= ARGV[2] or curClaim ~= ARGV[3] then
    return 0
end

if ARGV[1] == ARGV[4] then
    decoded.issuer = ARGV[5]
    decoded.subject_claim = ARGV[6]
    local encOk, encoded = pcall(cjson.encode, decoded)
    if not encOk or type(encoded) ~= 'string' then
        return redis.error_reply('ERR failed to encode provider identity JSON')
    end
    redis.call('SET', KEYS[1], encoded)
    return 1
end

local setType = redis.call('TYPE', KEYS[2]).ok
if setType ~= 'set' and setType ~= 'none' then
    return redis.error_reply('WRONGTYPE user provider set key is not a set')
end

redis.call('SET', KEYS[1], ARGV[7])
local added = redis.pcall('SADD', KEYS[2], KEYS[1])
if type(added) == 'table' and added.err then
    redis.call('SET', KEYS[1], existing)
    return redis.error_reply(added.err)
end

if KEYS[4] ~= KEYS[2] and redis.call('TYPE', KEYS[4]).ok == 'set' then
    redis.call('SREM', KEYS[4], KEYS[1])
end
return 1
`)

// createProviderIdentityScript writes the provider identity link and adds it
// to the user's reverse-lookup set as one atomic step, so a failed set write
// cannot leave a link behind that points at a user the caller then rolls back.
// A script is not transactional, so if the set write fails the script deletes
// the link it just wrote and returns the error.
// The script first checks that the user exists, so a concurrent DeleteUser
// cannot leave a link to a missing user. The link is written only if absent
// (set-if-absent), which is what keeps one (provider, subject) pair linked to
// one user. It returns 1 when the link was created, 0 when it already existed
// and -1 when the user does not exist.
//
// Provider identities don't expire (no TTL). The reverse-lookup set may contain
// stale references if identities are deleted independently; stale entries are
// cleaned up lazily during GetUserProviderIdentities reads.
//
// Cluster slot invariant: KEYS[1] to KEYS[3] are all built from s.keyPrefix,
// whose `{ns:name}` hash tag puts them on the same slot.
var createProviderIdentityScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[3]) == 0 then
    return -1
end
if redis.call('SET', KEYS[1], ARGV[1], 'NX') == false then
    return 0
end
local added = redis.pcall('SADD', KEYS[2], KEYS[1])
if type(added) == 'table' and added.err then
    redis.call('DEL', KEYS[1])
    return redis.error_reply(added.err)
end
return 1
`)

// CreateProviderIdentity links a provider identity to a user.
func (s *RedisStorage) CreateProviderIdentity(ctx context.Context, identity *storage.ProviderIdentity) error {
	if err := storage.ValidateProviderIdentity(identity); err != nil {
		return err
	}

	userKey := redisKey(s.keyPrefix, storage.KeyTypeUser, identity.UserID)
	key := redisProviderKey(s.keyPrefix, identity.ProviderID, identity.ProviderSubject)

	stored := storedProviderIdentity{
		UserID:          identity.UserID,
		ProviderID:      identity.ProviderID,
		ProviderSubject: identity.ProviderSubject,
		Issuer:          identity.Issuer,
		SubjectClaim:    identity.SubjectClaim,
		LinkedAt:        identity.LinkedAt.Unix(),
		LastUsedAt:      identity.LastUsedAt.Unix(),
	}

	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal identity: %w", err)
	}

	userProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, identity.UserID)
	created, err := createProviderIdentityScript.Run(ctx, s.client,
		[]string{key, userProviderSetKey, userKey}, data).Int()
	if err != nil {
		return fmt.Errorf("failed to store identity: %w", err)
	}
	if created < 0 {
		return fmt.Errorf("%w: user not found", storage.ErrNotFound)
	}
	if created == 0 {
		return fmt.Errorf("%w: provider identity already linked", storage.ErrAlreadyExists)
	}
	return nil
}

// CompareAndSwapProviderIdentity atomically updates a provider identity row iff
// its stored (UserID, Issuer, SubjectClaim) matches expected.
func (s *RedisStorage) CompareAndSwapProviderIdentity(
	ctx context.Context, expected, replacement *storage.ProviderIdentity,
) error {
	if err := storage.ValidateProviderIdentityCAS(expected, replacement); err != nil {
		return err
	}

	key := redisProviderKey(s.keyPrefix, replacement.ProviderID, replacement.ProviderSubject)
	newUserKey := redisKey(s.keyPrefix, storage.KeyTypeUser, replacement.UserID)
	newUserProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, replacement.UserID)
	oldUserProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, expected.UserID)

	stored := storedProviderIdentity{
		UserID:          replacement.UserID,
		ProviderID:      replacement.ProviderID,
		ProviderSubject: replacement.ProviderSubject,
		Issuer:          replacement.Issuer,
		SubjectClaim:    replacement.SubjectClaim,
		LinkedAt:        replacement.LinkedAt.Unix(),
		LastUsedAt:      replacement.LastUsedAt.Unix(),
	}
	data, err := json.Marshal(stored) //nolint:gosec // G117 - internal Redis storage serialization, not exposed to users
	if err != nil {
		return fmt.Errorf("failed to marshal identity: %w", err)
	}

	result, err := compareAndSwapProviderIdentityScript.Run(ctx, s.client,
		[]string{key, newUserProviderSetKey, newUserKey, oldUserProviderSetKey},
		expected.UserID, expected.Issuer, expected.SubjectClaim,
		replacement.UserID, replacement.Issuer, replacement.SubjectClaim,
		data,
	).Int()
	if err != nil {
		return fmt.Errorf("failed to swap identity: %w", err)
	}
	switch result {
	case 1:
		return nil
	case 0:
		return storage.ErrProviderIdentityChanged
	case -1:
		return fmt.Errorf("%w: user not found", storage.ErrNotFound)
	case -2:
		return fmt.Errorf("%w: provider identity not found", storage.ErrNotFound)
	default:
		return fmt.Errorf("unexpected swap identity script result: %d", result)
	}
}

// GetProviderIdentity retrieves a provider identity by provider ID and subject.
func (s *RedisStorage) GetProviderIdentity(
	ctx context.Context,
	providerID string,
	providerSubject string,
) (*storage.ProviderIdentity, error) {
	key := redisProviderKey(s.keyPrefix, providerID, providerSubject)

	data, err := s.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("%w: provider identity not found", storage.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}

	var stored storedProviderIdentity
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal identity: %w", err)
	}

	return &storage.ProviderIdentity{
		UserID:          stored.UserID,
		ProviderID:      stored.ProviderID,
		ProviderSubject: stored.ProviderSubject,
		Issuer:          stored.Issuer,
		SubjectClaim:    stored.SubjectClaim,
		LinkedAt:        time.Unix(stored.LinkedAt, 0),
		LastUsedAt:      time.Unix(stored.LastUsedAt, 0),
	}, nil
}

// updateLastUsedScript is a Lua script that atomically updates the LastUsedAt field
// of a provider identity. This prevents race conditions when multiple requests
// try to update the same identity concurrently.
// Returns 1 on success, 0 if the key doesn't exist.
var updateLastUsedScript = redis.NewScript(`
local data = redis.call('GET', KEYS[1])
if not data then
	return 0
end
local identity = cjson.decode(data)
identity.last_used_at = tonumber(ARGV[1])
redis.call('SET', KEYS[1], cjson.encode(identity))
return 1
`)

// UpdateProviderIdentityLastUsed updates the LastUsedAt timestamp for a provider identity.
// Uses a Lua script to ensure atomicity and prevent race conditions.
func (s *RedisStorage) UpdateProviderIdentityLastUsed(
	ctx context.Context, providerID, providerSubject string, lastUsedAt time.Time,
) error {
	key := redisProviderKey(s.keyPrefix, providerID, providerSubject)

	result, err := updateLastUsedScript.Run(ctx, s.client, []string{key}, lastUsedAt.Unix()).Int()
	if err != nil {
		return fmt.Errorf("failed to update identity: %w", err)
	}

	// Script returns 0 if the key doesn't exist
	if result == 0 {
		return fmt.Errorf("%w: provider identity not found", storage.ErrNotFound)
	}

	return nil
}

// GetUserProviderIdentities returns all provider identities linked to a user.
func (s *RedisStorage) GetUserProviderIdentities(ctx context.Context, userID string) ([]*storage.ProviderIdentity, error) {
	// Verify user exists
	userKey := redisKey(s.keyPrefix, storage.KeyTypeUser, userID)
	exists, err := s.client.Exists(ctx, userKey).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to check user existence: %w", err)
	}
	if exists == 0 {
		return nil, fmt.Errorf("%w: user not found", storage.ErrNotFound)
	}

	// Get user's provider identity keys
	userProviderSetKey := redisSetKey(s.keyPrefix, storage.KeyTypeUserProviders, userID)
	keys, err := s.client.SMembers(ctx, userProviderSetKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("failed to get provider identity keys: %w", err)
	}

	var identities []*storage.ProviderIdentity
	for _, key := range keys {
		data, err := s.client.Get(ctx, key).Bytes()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				// Stale set entry — the identity key has expired or was deleted.
				// Skip silently; stale entries are cleaned up during write
				// operations (DeleteUser, CreateProviderIdentity) to avoid
				// mutation side effects in this read-only method.
				continue
			}
			return nil, fmt.Errorf("failed to get identity: %w", err)
		}

		var stored storedProviderIdentity
		if err := json.Unmarshal(data, &stored); err != nil {
			return nil, fmt.Errorf("failed to unmarshal identity: %w", err)
		}
		if stored.UserID != userID {
			// Stale reverse-index entry after the identity moved to another user.
			continue
		}

		identities = append(identities, &storage.ProviderIdentity{
			UserID:          stored.UserID,
			ProviderID:      stored.ProviderID,
			ProviderSubject: stored.ProviderSubject,
			Issuer:          stored.Issuer,
			SubjectClaim:    stored.SubjectClaim,
			LinkedAt:        time.Unix(stored.LinkedAt, 0),
			LastUsedAt:      time.Unix(stored.LastUsedAt, 0),
		})
	}

	return identities, nil
}

// -----------------------
// Serialization Helpers
// -----------------------

// marshalRequester serializes a fosite.Requester to JSON.
// The full session is serialized as a JSON blob to preserve all session data
// including JWT claims, headers, and upstream session IDs. This is critical
// for token refresh — fosite's JWT strategy requires the session to implement
// oauth2.JWTSessionContainer, which redisSession did not.
func marshalRequester(request oauth2.Requester) ([]byte, error) {
	sessionData, err := json.Marshal(request.GetSession())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal session: %w", err)
	}

	var clientID string
	if client := request.GetClient(); client != nil {
		clientID = client.GetID()
	}

	stored := storedSession{
		ClientID:          clientID,
		RequestedAt:       request.GetRequestedAt(),
		RequestedScopes:   request.GetRequestedScopes(),
		GrantedScopes:     request.GetGrantedScopes(),
		RequestedAudience: request.GetRequestedAudience(),
		GrantedAudience:   request.GetGrantedAudience(),
		RequestedResource: request.GetRequestedResource(),
		GrantedResource:   request.GetGrantedResource(),
		Form:              request.GetRequestForm(),
		RequestID:         request.GetID(),
		Session:           sessionData,
	}

	return json.Marshal(stored)
}

// unmarshalRequester deserializes an oauth2.Requester from JSON.
// It requires storage access to look up the client and a session factory
// to create the correct session type for deserialization.
//
// The client lookup goes to this backend directly, below ClientAdmissionStorage,
// so it is identity-only: it names the client a stored session belongs to and
// does not prove that client is still admitted. That is safe because the provider
// always compares the session's client ID with the client the request
// authenticated through the admitted store, and a removed client cannot
// authenticate. Do not use a rehydrated client as an authentication result.
func unmarshalRequester(ctx context.Context, data []byte, s *RedisStorage) (oauth2.Requester, error) {
	var stored storedSession
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}

	// A synthetic client (see NewSyntheticClient) was never registered via
	// RegisterClient, so its ID alone reconstructs it rather than looking it
	// up through the client registry.
	var client oauth2.Client
	if storage.IsSyntheticClientID(stored.ClientID) {
		client = storage.NewSyntheticClient(stored.ClientID)
	} else {
		fetchedClient, err := s.GetClient(ctx, stored.ClientID)
		if err != nil {
			slog.WarnContext(ctx, "failed to resolve client for stored session",
				"client_id", stored.ClientID, "error", err)
			return nil, fmt.Errorf("failed to get client for session: %w", err)
		}
		client = fetchedClient
	}

	// Create a session prototype via factory, then deserialize the full session
	// blob into it. This preserves JWT claims, headers, and upstream session IDs.
	sess := defaultSessionFactory("", "", "")
	if len(stored.Session) > 0 {
		if err := json.Unmarshal(stored.Session, sess); err != nil {
			return nil, fmt.Errorf("failed to unmarshal session data: %w", err)
		}
	}

	return &oauth2.Request{
		ID:                stored.RequestID,
		RequestedAt:       stored.RequestedAt,
		Client:            client,
		RequestedScope:    stored.RequestedScopes,
		GrantedScope:      stored.GrantedScopes,
		RequestedAudience: stored.RequestedAudience,
		GrantedAudience:   stored.GrantedAudience,
		RequestedResource: stored.RequestedResource,
		GrantedResource:   stored.GrantedResource,
		Form:              url.Values(stored.Form),
		Session:           sess,
	}, nil
}

// getTTLFromRequester extracts the TTL from an oauth2.Requester session.
func getTTLFromRequester(request oauth2.Requester, tokenType oauth2.TokenType, defaultTTL time.Duration) time.Duration {
	if request == nil {
		return defaultTTL
	}

	sess := request.GetSession()
	if sess == nil {
		return defaultTTL
	}

	expTime := sess.GetExpiresAt(tokenType)
	if expTime.IsZero() {
		return defaultTTL
	}

	ttl := time.Until(expTime)
	if ttl <= 0 {
		return defaultTTL
	}

	return ttl
}

// Compile-time interface compliance checks
var (
	_ storage.Storage                          = (*RedisStorage)(nil)
	_ storage.PendingAuthorizationStorage      = (*RedisStorage)(nil)
	_ storage.DeviceCodeStorage                = (*RedisStorage)(nil)
	_ storage.PendingDeviceLoginStorage        = (*RedisStorage)(nil)
	_ storage.PendingDeviceConfirmationStorage = (*RedisStorage)(nil)
	_ storage.ClientRegistry                   = (*RedisStorage)(nil)
	_ storage.UpstreamTokenStorage             = (*RedisStorage)(nil)
	_ storage.UserStorage                      = (*RedisStorage)(nil)
	_ storage.ProviderIdentitySwapper          = (*RedisStorage)(nil)
	_ storage.DCRCredentialStore               = (*RedisStorage)(nil)
	_ storage.AssertionJWTConsumer             = (*RedisStorage)(nil)
	_ storage.LegacyDataMigrator               = (*RedisStorage)(nil)
)
