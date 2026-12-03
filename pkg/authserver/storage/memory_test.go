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

// Tests use the withStorage helper which calls t.Parallel() internally,
// making all subtests parallel despite not having explicit t.Parallel() calls.
//
//nolint:paralleltest // parallel execution handled by withStorage helper
package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
	"github.com/stacklok/toolhive/pkg/authserver/internal/fositejose"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	authsession "github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// withMaxCIMDClients overrides defaultMaxMemoryCIMDClients, so tests can
// reach the CIMD cap.
func withMaxCIMDClients(n int) MemoryStorageOption {
	return func(s *MemoryStorage) {
		s.maxCIMDClients = n
	}
}

// withClientClock sets the clock used for client expiry, exchange grants, and
// the rotated-refresh-token window and tombstone expiry checks, so tests can
// move past a TTL or the window without sleeping. Live token rows, the
// tombstone's expiresAt copied from them, and cleanupExpired still use the
// wall clock.
func withClientClock(now func() time.Time) MemoryStorageOption {
	return func(s *MemoryStorage) {
		s.now = now
	}
}

// dcrClient builds a DCR-issued public client (carrying registration.DCRIssued's
// marker) for tests that exercise eviction/renewal gating, which requires the
// real marker rather than a bare mockClient.
func dcrClient(t *testing.T, id string) fosite.Client {
	t.Helper()
	client, err := registration.New(registration.Config{
		ID:                      id,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
		RedirectURIs:            []string{"https://app.example/cb"},
	})
	require.NoError(t, err)
	require.True(t, registration.DCRIssued(client), "precondition: dcrClient must carry the DCRIssued marker")
	return client
}

// --- Mock Types ---

type mockSession struct {
	subject   string
	expiresAt map[fosite.TokenType]time.Time
}

func newMockSession() *mockSession {
	return &mockSession{subject: "test-subject", expiresAt: make(map[fosite.TokenType]time.Time)}
}

func (s *mockSession) SetExpiresAt(key fosite.TokenType, exp time.Time) { s.expiresAt[key] = exp }
func (s *mockSession) GetExpiresAt(key fosite.TokenType) time.Time      { return s.expiresAt[key] }
func (*mockSession) GetUsername() string                                { return "" }
func (s *mockSession) GetSubject() string                               { return s.subject }
func (s *mockSession) Clone() fosite.Session {
	clone := &mockSession{subject: s.subject, expiresAt: make(map[fosite.TokenType]time.Time)}
	for k, v := range s.expiresAt {
		clone.expiresAt[k] = v
	}
	return clone
}

type mockClient struct {
	id            string
	secret        []byte
	redirectURIs  []string
	grantTypes    []string
	responseTypes []string
	scopes        []string
	public        bool
}

func (c *mockClient) GetID() string                      { return c.id }
func (c *mockClient) GetHashedSecret() []byte            { return c.secret }
func (c *mockClient) GetRedirectURIs() []string          { return c.redirectURIs }
func (c *mockClient) GetGrantTypes() fosite.Arguments    { return c.grantTypes }
func (c *mockClient) GetResponseTypes() fosite.Arguments { return c.responseTypes }
func (c *mockClient) GetScopes() fosite.Arguments        { return c.scopes }
func (c *mockClient) IsPublic() bool                     { return c.public }
func (*mockClient) GetAudience() fosite.Arguments        { return nil }

type mockRequester struct {
	id                string
	requestedAt       time.Time
	client            fosite.Client
	requestedScopes   fosite.Arguments
	requestedAudience fosite.Arguments
	grantedScopes     fosite.Arguments
	grantedAudience   fosite.Arguments
	form              url.Values
	session           fosite.Session
}

func newMockRequester(id string, client fosite.Client) *mockRequester {
	return &mockRequester{
		id: id, requestedAt: time.Now(), client: client,
		requestedScopes: fosite.Arguments{"openid", "profile"}, grantedScopes: fosite.Arguments{"openid"},
		requestedAudience: fosite.Arguments{}, grantedAudience: fosite.Arguments{},
		form: make(url.Values), session: newMockSession(),
	}
}

func newMockRequesterWithExpiration(id string, client fosite.Client, tokenType fosite.TokenType, expiresAt time.Time) *mockRequester {
	session := newMockSession()
	session.SetExpiresAt(tokenType, expiresAt)
	return &mockRequester{
		id: id, requestedAt: time.Now(), client: client,
		requestedScopes: fosite.Arguments{"openid", "profile"}, grantedScopes: fosite.Arguments{"openid"},
		requestedAudience: fosite.Arguments{}, grantedAudience: fosite.Arguments{},
		form: make(url.Values), session: session,
	}
}

func (r *mockRequester) SetID(id string)                           { r.id = id }
func (r *mockRequester) GetID() string                             { return r.id }
func (r *mockRequester) GetRequestedAt() time.Time                 { return r.requestedAt }
func (r *mockRequester) GetClient() fosite.Client                  { return r.client }
func (r *mockRequester) GetRequestedScopes() fosite.Arguments      { return r.requestedScopes }
func (r *mockRequester) GetRequestedAudience() fosite.Arguments    { return r.requestedAudience }
func (r *mockRequester) SetRequestedScopes(s fosite.Arguments)     { r.requestedScopes = s }
func (r *mockRequester) SetRequestedAudience(aud fosite.Arguments) { r.requestedAudience = aud }
func (r *mockRequester) AppendRequestedScope(scope string) {
	r.requestedScopes = append(r.requestedScopes, scope)
}
func (r *mockRequester) GetGrantedScopes() fosite.Arguments   { return r.grantedScopes }
func (r *mockRequester) GetGrantedAudience() fosite.Arguments { return r.grantedAudience }
func (r *mockRequester) GrantScope(scope string)              { r.grantedScopes = append(r.grantedScopes, scope) }
func (r *mockRequester) GrantAudience(aud string)             { r.grantedAudience = append(r.grantedAudience, aud) }
func (r *mockRequester) GetSession() fosite.Session           { return r.session }
func (r *mockRequester) SetSession(s fosite.Session)          { r.session = s }
func (r *mockRequester) GetRequestForm() url.Values           { return r.form }
func (*mockRequester) Merge(_ fosite.Requester)               {}
func (r *mockRequester) Sanitize(_ []string) fosite.Requester { return r }

// --- Test Helpers ---

func withStorage(t *testing.T, fn func(context.Context, *MemoryStorage)) {
	t.Helper()
	t.Parallel()
	storage := NewMemoryStorage()
	defer storage.Close()
	fn(t.Context(), storage)
}

func requireNotFoundError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNotFound, "should match storage.ErrNotFound")
	assert.ErrorIs(t, err, fosite.ErrNotFound, "should match fosite.ErrNotFound")
}

// requireStampedCopy asserts got is the configured-stamped read-back of want,
// and that the value held in s.clients is want itself, never a wrapper.
func requireStampedCopy(t *testing.T, s *MemoryStorage, want, got fosite.Client) {
	t.Helper()
	s.mu.RLock()
	assert.Same(t, want, s.clients[want.GetID()])
	s.mu.RUnlock()
	require.True(t, registration.IsConfigured(got))
	assert.Equal(t, want.GetID(), got.GetID())
	assert.Equal(t, want.GetScopes(), got.GetScopes())
	assert.Equal(t, want.IsPublic(), got.IsPublic())
}

func testClient() *mockClient { return &mockClient{id: "test-client"} }

// --- Basic Tests ---

func TestNewMemoryStorage(t *testing.T) {
	t.Parallel()
	storage := NewMemoryStorage()
	defer storage.Close()

	require.NotNil(t, storage)
	assert.NotNil(t, storage.clients)
	assert.NotNil(t, storage.authCodes)
	assert.NotNil(t, storage.accessTokens)
	assert.NotNil(t, storage.refreshTokens)
	assert.NotNil(t, storage.pkceRequests)
	assert.NotNil(t, storage.upstreamTokens)
	assert.NotNil(t, storage.invalidatedCodes)
	assert.NotNil(t, storage.clientAssertionJWTs)
	assert.Equal(t, DefaultCleanupInterval, storage.cleanupInterval)
}

func TestNewMemoryStorage_WithCleanupInterval(t *testing.T) {
	t.Parallel()
	customInterval := 1 * time.Minute
	storage := NewMemoryStorage(WithCleanupInterval(customInterval))
	defer storage.Close()
	assert.Equal(t, customInterval, storage.cleanupInterval)
}

func TestMemoryStorage_ImplementsStorage(t *testing.T) {
	t.Parallel()
	var _ Storage = (*MemoryStorage)(nil)
}

// --- Client Tests ---

func TestMemoryStorage_Client(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		clientID string
		setup    func(*MemoryStorage)
		wantErr  bool
	}{
		{"existing client", "test-client", func(s *MemoryStorage) {
			_ = s.RegisterClient(context.Background(), &mockClient{id: "test-client"})
		}, false},
		{"non-existent client", "non-existent", func(_ *MemoryStorage) {}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				tt.setup(s)
				client, err := s.GetClient(ctx, tt.clientID)
				if tt.wantErr {
					requireNotFoundError(t, err)
					assert.Nil(t, client)
				} else {
					require.NoError(t, err)
					assert.Equal(t, tt.clientID, client.GetID())
				}
			})
		})
	}
}

// storedPrivateKeyJWTClientCases are stored clients that GetClient must
// recheck against the current private_key_jwt key limits. Shared by the
// memory and Redis backends.
func storedPrivateKeyJWTClientCases() []struct {
	name    string
	keys    []jose.JSONWebKey
	wantErr bool
} {
	key := func(bits, e int) jose.JSONWebKey {
		return jose.JSONWebKey{Key: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: e}, Use: "sig"}
	}
	tooMany := make([]jose.JSONWebKey, 11)
	for i := range tooMany {
		tooMany[i] = key(2048, 65537)
	}
	return []struct {
		name    string
		keys    []jose.JSONWebKey
		wantErr bool
	}{
		{"valid key loads", []jose.JSONWebKey{key(2048, 65537)}, false},
		{"oversized modulus", []jose.JSONWebKey{key(8193, 65537)}, true},
		{"oversized exponent", []jose.JSONWebKey{key(2048, 65539)}, true},
		{"too many keys", tooMany, true},
	}
}

func storedPrivateKeyJWTClient(id string, keys []jose.JSONWebKey) *fosite.DefaultOpenIDConnectClient {
	return &fosite.DefaultOpenIDConnectClient{
		DefaultClient:                     &fosite.DefaultClient{ID: id},
		TokenEndpointAuthMethod:           oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlgorithm: "RS256",
		JSONWebKeys:                       fositejose.ToFositeKeySet(&jose.JSONWebKeySet{Keys: keys}),
	}
}

func TestMemoryStorage_GetClientRechecksPrivateKeyJWTKeys(t *testing.T) {
	t.Parallel()
	for _, tt := range storedPrivateKeyJWTClientCases() {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				client := storedPrivateKeyJWTClient("stored-client", tt.keys)
				require.NoError(t, s.RegisterClient(ctx, client))
				got, err := s.GetClient(ctx, client.GetID())
				if tt.wantErr {
					require.ErrorIs(t, err, fosite.ErrInvalidClient)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, client.GetID(), got.GetID())
			})
		})
	}
}

func TestMemoryStorage_RegisterClient(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		client := &mockClient{id: "test-client"}
		require.NoError(t, s.RegisterClient(ctx, client))
		retrieved, err := s.GetClient(ctx, "test-client")
		require.NoError(t, err)
		assert.Equal(t, client, retrieved)
	})
}

func TestMemoryStorage_RegisterClient_RejectsSyntheticPrefix(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		client := &mockClient{id: SyntheticClientIDPrefix + "delegate"}
		err := s.RegisterClient(ctx, client)
		require.ErrorIs(t, err, ErrReservedClientID)

		_, err = s.GetClient(ctx, client.id)
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// TestMemoryStorage_RegisterClient_AlwaysCreateOnly pins the security fix:
// RegisterClient never overwrites an existing client, regardless of whether
// the existing registration is DCR-issued or pre-provisioned. A caller that
// needs authoritative replacement of an operator-declared client must use
// ReconcileConfiguredClient instead.
func TestMemoryStorage_RegisterClient_AlwaysCreateOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		existing fosite.Client
	}{
		{"existing is DCR-issued", nil}, // replaced with dcrClient(t, id) below
		{"existing is pre-provisioned", &mockClient{id: "existing"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s := NewMemoryStorage()
			defer s.Close()

			existing := tt.existing
			if existing == nil {
				existing = dcrClient(t, "existing")
			}
			require.NoError(t, s.RegisterClient(ctx, existing))

			err := s.RegisterClient(ctx, &mockClient{id: "existing", public: true})
			require.ErrorIs(t, err, ErrAlreadyExists)

			// The original registration must be untouched.
			retrieved, err := s.GetClient(ctx, "existing")
			require.NoError(t, err)
			assert.Equal(t, existing, retrieved)
		})
	}
}

// newConfiguredPrivateKeyJWTClient builds a pre-provisioned private_key_jwt
// client holding a fresh public key.
func newConfiguredPrivateKeyJWTClient(t *testing.T, id string) fosite.Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	client, err := registration.NewStaticDelegateClient(registration.Config{
		ID:                      id,
		TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: "k", Use: "sig", Algorithm: string(jose.RS256),
		}}},
		Scopes:   []string{"openid"},
		Audience: []string{"https://mcp.example"},
	})
	require.NoError(t, err)
	return client
}

// requireKeyRotationOverwrites reconciles two private_key_jwt clients with the
// same ID but different keys and checks the second replaces the first.
func requireKeyRotationOverwrites(t *testing.T, s Storage) {
	t.Helper()
	ctx := t.Context()
	first := newConfiguredPrivateKeyJWTClient(t, "broker")
	require.NoError(t, s.ReconcileConfiguredClient(ctx, first))
	rotated := newConfiguredPrivateKeyJWTClient(t, "broker")
	require.NoError(t, s.ReconcileConfiguredClient(ctx, rotated))

	got, err := s.GetClient(ctx, "broker")
	require.NoError(t, err)
	assert.False(t, registration.DCRIssued(got))
	oidc, ok := got.(fosite.OpenIDConnectClient)
	require.True(t, ok)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodPrivateKeyJWT, oidc.GetTokenEndpointAuthMethod())
	assert.Equal(t, rotated.(fosite.OpenIDConnectClient).GetJSONWebKeys().Keys[0].Key, oidc.GetJSONWebKeys().Keys[0].Key)
}

// requireSecretClientShapes round-trips an unpinned and a client_secret_post
// pinned delegate client, then reconciles the same ID from unpinned to pinned
// and checks the stored row switches shape.
func requireSecretClientShapes(t *testing.T, s Storage) {
	t.Helper()
	ctx := t.Context()
	build := func(id, method string) fosite.Client {
		client, err := registration.NewStaticDelegateClient(registration.Config{
			ID:                      id,
			Secret:                  "a-delegate-secret-of-sufficient-length",
			TokenEndpointAuthMethod: method,
			Scopes:                  []string{"openid"},
			Audience:                []string{"https://mcp.example"},
		})
		require.NoError(t, err)
		return client
	}

	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("unpinned", "")))
	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("pinned", oauthproto.TokenEndpointAuthMethodClientSecretPost)))

	unpinned, err := s.GetClient(ctx, "unpinned")
	require.NoError(t, err)
	assert.NotImplements(t, (*fosite.OpenIDConnectClient)(nil), unpinned)
	assert.NotEmpty(t, unpinned.GetHashedSecret())
	assert.False(t, registration.DCRIssued(unpinned))

	pinned, err := s.GetClient(ctx, "pinned")
	require.NoError(t, err)
	assert.Implements(t, (*fosite.OpenIDConnectClient)(nil), pinned)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost,
		pinned.(fosite.OpenIDConnectClient).GetTokenEndpointAuthMethod())
	assert.NotEmpty(t, pinned.GetHashedSecret())
	assert.False(t, registration.DCRIssued(pinned))

	require.NoError(t, s.ReconcileConfiguredClient(ctx, build("unpinned", oauthproto.TokenEndpointAuthMethodClientSecretPost)))
	switched, err := s.GetClient(ctx, "unpinned")
	require.NoError(t, err)
	assert.Implements(t, (*fosite.OpenIDConnectClient)(nil), switched)
	assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost,
		switched.(fosite.OpenIDConnectClient).GetTokenEndpointAuthMethod())
	assert.NotEmpty(t, switched.GetHashedSecret())
}

func TestMemoryStorage_ReconcileConfiguredSecretClientShapes(t *testing.T) {
	t.Parallel()
	s := NewMemoryStorage()
	defer s.Close()
	requireSecretClientShapes(t, s)
}

func TestMemoryStorage_ReconcileConfiguredPrivateKeyJWTClient(t *testing.T) {
	t.Parallel()
	s := NewMemoryStorage()
	defer s.Close()
	requireKeyRotationOverwrites(t, s)
}

// TestMemoryStorage_ReconcileConfiguredClient covers the create/idempotent/
// reject matrix ReconcileConfiguredClient must implement: create when
// absent, no-op on an equivalent record, and refuse with ErrAlreadyExists
// when the existing record is DCR-issued. Replacing a configured client is
// covered by TestReconcileConfiguredClient_SharedBehaviour.
func TestMemoryStorage_ReconcileConfiguredClient(t *testing.T) {
	t.Parallel()

	newConfigured := func(id string, scopes []string) fosite.Client {
		return &fosite.DefaultClient{ID: id, Scopes: scopes, Public: false}
	}

	t.Run("creates when absent", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		client := newConfigured("configured", []string{"openid"})
		require.NoError(t, s.ReconcileConfiguredClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "configured")
		require.NoError(t, err)
		requireStampedCopy(t, s, client, retrieved)
	})

	t.Run("idempotent on matching fingerprint", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		first := newConfigured("configured", []string{"openid"})
		require.NoError(t, s.ReconcileConfiguredClient(ctx, first))

		// A second call with an equivalent (but not identical) client value --
		// simulating a restart re-deriving the same configuration -- succeeds.
		second := newConfigured("configured", []string{"openid"})
		require.NoError(t, s.ReconcileConfiguredClient(ctx, second))

		retrieved, err := s.GetClient(ctx, "configured")
		require.NoError(t, err)
		requireStampedCopy(t, s, second, retrieved)
	})

	t.Run("refuses to overwrite a DCR-issued client", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "configured")))

		err := s.ReconcileConfiguredClient(ctx, newConfigured("configured", []string{"openid"}))
		require.ErrorIs(t, err, ErrAlreadyExists)
	})

	t.Run("rejects a client carrying the DCR-issued marker", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		err := s.ReconcileConfiguredClient(ctx, dcrClient(t, "configured"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not carry the DCR-issued marker")
	})
}

// TestMemoryStorage_UpsertDCRIssuedClient covers the create/replace/reject
// matrix UpsertDCRIssuedClient must implement: create when absent, replace
// (and renew the eviction position) when the existing record is itself
// DCR-issued, refuse with ErrAlreadyExists when the existing record is NOT
// DCR-issued (the critical protection: a configured/SPIFFE client must never
// be clobbered by this path), and refuse when the incoming client itself does
// not carry the DCR-issued marker (misuse guard).
func TestMemoryStorage_UpsertDCRIssuedClient(t *testing.T) {
	t.Parallel()

	t.Run("creates when absent", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		client := dcrClient(t, "https://cimd.example/client.json")
		require.NoError(t, s.UpsertDCRIssuedClient(ctx, client))

		retrieved, err := s.GetClient(ctx, "https://cimd.example/client.json")
		require.NoError(t, err)
		assert.Equal(t, client, retrieved)
	})

	t.Run("replaces and renews when existing row is DCR-issued", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		clock := newManualClock()
		s := NewMemoryStorage(withClientClock(clock.Now))
		defer s.Close()

		first := dcrClient(t, "https://cimd.example/client.json")
		require.NoError(t, s.UpsertDCRIssuedClient(ctx, first))

		// A distinguishing field on the replacement proves the replace branch
		// actually overwrote the stored data rather than being a silent no-op.
		second, err := registration.New(registration.Config{
			ID:                      "https://cimd.example/client.json",
			TokenEndpointAuthMethod: oauthproto.TokenEndpointAuthMethodNone,
			RedirectURIs:            []string{"https://app.example/cb-v2"},
		})
		require.NoError(t, err)
		clock.Advance(time.Hour)
		require.NoError(t, s.UpsertDCRIssuedClient(ctx, second))

		retrieved, err := s.GetClient(ctx, "https://cimd.example/client.json")
		require.NoError(t, err)
		assert.Equal(t, second, retrieved, "second call must replace the stored row")

		// The replace reset the expiry to DefaultDCRClientTTL from the
		// second call, not the first.
		clock.Advance(DefaultDCRClientTTL - time.Minute)
		_, err = s.GetClient(ctx, "https://cimd.example/client.json")
		require.NoError(t, err, "upsert must renew the expiry")
		clock.Advance(time.Minute)
		_, err = s.GetClient(ctx, "https://cimd.example/client.json")
		requireNotFoundError(t, err)
	})

	t.Run("refuses to overwrite a non-DCR-issued client", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		configured := &fosite.DefaultClient{ID: "https://cimd.example/configured.json", Public: false}
		require.NoError(t, s.ReconcileConfiguredClient(ctx, configured))

		err := s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/configured.json"))
		require.ErrorIs(t, err, ErrAlreadyExists)

		// The original registration must be untouched.
		retrieved, err := s.GetClient(ctx, "https://cimd.example/configured.json")
		require.NoError(t, err)
		requireStampedCopy(t, s, configured, retrieved)
	})

	t.Run("rejects a client not carrying the DCR-issued marker", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s := NewMemoryStorage()
		defer s.Close()

		err := s.UpsertDCRIssuedClient(ctx, &mockClient{id: "not-dcr"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must carry the DCR-issued marker")

		_, err = s.GetClient(ctx, "not-dcr")
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// manualClock is a clock a test advances by hand, so client expiry can be
// exercised without sleeping.
type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func newManualClock() *manualClock {
	return &manualClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newClockedMemoryStorage returns a MemoryStorage capped at maxDCR whose
// client expiry runs on a manual clock.
func newClockedMemoryStorage(t *testing.T, maxDCR int) (*MemoryStorage, *manualClock) {
	t.Helper()
	clock := newManualClock()
	s := NewMemoryStorage(WithMaxDCRClients(maxDCR), withClientClock(clock.Now))
	t.Cleanup(func() { _ = s.Close() })
	return s, clock
}

// TestMemoryStorage_RegisterClient_CapRejectsWithoutEvicting pins the
// reject-only cap: at the cap a registration fails with ErrClientCapacity,
// and no existing client is evicted however old it is.
func TestMemoryStorage_RegisterClient_CapRejectsWithoutEvicting(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, clock := newClockedMemoryStorage(t, 3)

	ids := []string{"client-1", "client-2", "client-3"}
	for _, id := range ids {
		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, id)))
	}
	// Age every client past the hour the old eviction floor protected.
	clock.Advance(2 * time.Hour)

	require.ErrorIs(t, s.RegisterClient(ctx, dcrClient(t, "client-1")), ErrAlreadyExists,
		"a duplicate is still rejected as a duplicate")

	err := s.RegisterClient(ctx, dcrClient(t, "client-4"))
	require.ErrorIs(t, err, ErrClientCapacity)
	var capErr *ClientCapacityError
	require.ErrorAs(t, err, &capErr)
	assert.Equal(t, DefaultUnusedDCRClientTTL-2*time.Hour, capErr.RetryAfter,
		"Retry-After must be the time until the oldest client expires")
	assert.Equal(t, 3, capErr.Cap)

	for _, id := range ids {
		_, err := s.GetClient(ctx, id)
		require.NoError(t, err, "client %q must not be evicted", id)
	}
	_, err = s.GetClient(ctx, "client-4")
	requireNotFoundError(t, err)
}

// TestMemoryStorage_RegisterClient_CapIgnoresUncountedClients pins which
// clients the cap counts: operator-configured and CIMD clients are neither
// counted nor rejected.
func TestMemoryStorage_RegisterClient_CapIgnoresUncountedClients(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, _ := newClockedMemoryStorage(t, 2)

	require.NoError(t, s.ReconcileConfiguredClient(ctx, &fosite.DefaultClient{ID: "configured-1"}))
	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/client.json")))
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "dcr-1")))
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "dcr-2")),
		"configured and CIMD clients must not use up the cap")
	require.ErrorIs(t, s.RegisterClient(ctx, dcrClient(t, "dcr-3")), ErrClientCapacity)

	// At the cap, uncounted clients are still accepted.
	require.NoError(t, s.ReconcileConfiguredClient(ctx, &fosite.DefaultClient{ID: "configured-2"}))
	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/other.json")))

	count, err := s.CountDCRClients(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)
	for _, id := range []string{"configured-1", "configured-2", "https://cimd.example/client.json"} {
		_, err := s.GetClient(ctx, id)
		require.NoError(t, err, "client %q must be unaffected by the cap", id)
	}
}

// TestMemoryStorage_UpsertDCRIssuedClient_CIMDCap pins the separate cap on
// CIMD rows: a new row past it is refused without touching existing rows,
// replacing an existing row still succeeds, and the cap frees on expiry.
func TestMemoryStorage_UpsertDCRIssuedClient_CIMDCap(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	clock := newManualClock()
	s := NewMemoryStorage(withMaxCIMDClients(2), withClientClock(clock.Now))
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/a.json")))
	clock.Advance(time.Hour)
	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/b.json")))

	err := s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/c.json"))
	var capErr *ClientCapacityError
	require.ErrorAs(t, err, &capErr)
	assert.Equal(t, DefaultDCRClientTTL-time.Hour, capErr.RetryAfter)
	assert.Equal(t, 2, capErr.Cap, "the CIMD cap, not the DCR cap")
	_, err = s.GetClient(ctx, "https://cimd.example/c.json")
	requireNotFoundError(t, err)

	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/a.json")),
		"replacing an existing CIMD row is allowed at the cap")
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "dcr-1")),
		"the CIMD cap does not limit DCR registrations")

	clock.Advance(DefaultDCRClientTTL)
	require.NoError(t, s.UpsertDCRIssuedClient(ctx, dcrClient(t, "https://cimd.example/c.json")),
		"expired CIMD rows free the cap")
}

// TestMemoryStorage_RenewClientTTL_CIMD pins that renewing a CIMD row moves
// its expiry without counting it against the DCR cap.
func TestMemoryStorage_RenewClientTTL_CIMD(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, clock := newClockedMemoryStorage(t, 10)
	client := dcrClient(t, "https://cimd.example/client.json")
	require.NoError(t, s.UpsertDCRIssuedClient(ctx, client))

	clock.Advance(DefaultDCRClientTTL - time.Minute)
	require.NoError(t, s.RenewClientTTL(ctx, client))
	clock.Advance(time.Hour)
	_, err := s.GetClient(ctx, client.GetID())
	require.NoError(t, err, "renewal must extend the CIMD row")
	count, err := s.CountDCRClients(ctx)
	require.NoError(t, err)
	assert.Zero(t, count)
}

// TestMemoryStorage_RegisterClient_CapFreesOnExpiry pins that a full map
// drains on its own: once the oldest client's TTL passes, a registration at
// the cap succeeds.
func TestMemoryStorage_RegisterClient_CapFreesOnExpiry(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, clock := newClockedMemoryStorage(t, 2)

	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "oldest")))
	clock.Advance(time.Hour)
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "newer")))
	require.ErrorIs(t, s.RegisterClient(ctx, dcrClient(t, "rejected")), ErrClientCapacity)

	clock.Advance(DefaultUnusedDCRClientTTL - time.Hour)
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "admitted")))

	_, err := s.GetClient(ctx, "oldest")
	requireNotFoundError(t, err)
	_, err = s.GetClient(ctx, "newer")
	require.NoError(t, err)
}

// TestMemoryStorage_RegisterClient_UnlimitedCap pins that a zero cap never
// rejects for capacity.
func TestMemoryStorage_RegisterClient_UnlimitedCap(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, _ := newClockedMemoryStorage(t, 0)
	for i := range 50 {
		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, fmt.Sprintf("client-%d", i))))
	}
}

// TestMemoryStorage_DefaultMaxDCRClients pins the default cap.
func TestMemoryStorage_DefaultMaxDCRClients(t *testing.T) {
	t.Parallel()

	s := NewMemoryStorage()
	defer s.Close()
	assert.Equal(t, DefaultMaxDCRClients, s.maxDCRClients)
	assert.Equal(t, 10000, DefaultMaxDCRClients)
}

// TestMemoryStorage_ClientExpiry pins the DCR client lifetimes: a new client
// lives DefaultUnusedDCRClientTTL, its first token exchange (RenewClientTTL)
// raises that to DefaultDCRClientTTL, and a pre-provisioned client never
// expires.
func TestMemoryStorage_ClientExpiry(t *testing.T) {
	t.Parallel()

	t.Run("unused client expires after the unused TTL", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newClockedMemoryStorage(t, 0)

		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "unused")))
		clock.Advance(DefaultUnusedDCRClientTTL - time.Second)
		_, err := s.GetClient(ctx, "unused")
		require.NoError(t, err)

		clock.Advance(time.Second)
		_, err = s.GetClient(ctx, "unused")
		requireNotFoundError(t, err)
		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "unused")),
			"an expired client ID is free again")
	})

	t.Run("renewal raises the TTL to the used-client TTL", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newClockedMemoryStorage(t, 0)

		client := dcrClient(t, "used")
		require.NoError(t, s.RegisterClient(ctx, client))
		clock.Advance(time.Hour)
		require.NoError(t, s.RenewClientTTL(ctx, client))

		clock.Advance(DefaultDCRClientTTL - time.Second)
		_, err := s.GetClient(ctx, "used")
		require.NoError(t, err, "a used client must outlive the unused TTL")
		clock.Advance(time.Second)
		_, err = s.GetClient(ctx, "used")
		requireNotFoundError(t, err)
	})

	t.Run("renewing an expired client does not revive it", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newClockedMemoryStorage(t, 0)

		client := dcrClient(t, "gone")
		require.NoError(t, s.RegisterClient(ctx, client))
		clock.Advance(DefaultUnusedDCRClientTTL)
		require.NoError(t, s.RenewClientTTL(ctx, client))
		_, err := s.GetClient(ctx, "gone")
		requireNotFoundError(t, err)
	})

	t.Run("pre-provisioned client never expires", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newClockedMemoryStorage(t, 0)

		require.NoError(t, s.ReconcileConfiguredClient(ctx, &fosite.DefaultClient{ID: "permanent"}))
		clock.Advance(10 * DefaultDCRClientTTL)
		_, err := s.GetClient(ctx, "permanent")
		require.NoError(t, err)
	})

	t.Run("cleanup removes expired clients", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newClockedMemoryStorage(t, 0)

		require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "expiring")))
		require.NoError(t, s.ReconcileConfiguredClient(ctx, &fosite.DefaultClient{ID: "permanent"}))
		clock.Advance(DefaultUnusedDCRClientTTL)
		s.cleanupExpired()

		s.mu.RLock()
		defer s.mu.RUnlock()
		assert.NotContains(t, s.clients, "expiring")
		assert.NotContains(t, s.dcrClientExpiry, "expiring")
		assert.Contains(t, s.clients, "permanent")
	})
}

// TestMemoryStorage_CountDCRClients pins the live-client gauge source: only
// unexpired clients counted against the cap are reported.
func TestMemoryStorage_CountDCRClients(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	s, clock := newClockedMemoryStorage(t, 0)

	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "dcr-1")))
	clock.Advance(time.Hour)
	require.NoError(t, s.RegisterClient(ctx, dcrClient(t, "dcr-2")))
	require.NoError(t, s.ReconcileConfiguredClient(ctx, &fosite.DefaultClient{ID: "configured"}))

	count, err := s.CountDCRClients(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)

	clock.Advance(DefaultUnusedDCRClientTTL - time.Hour)
	count, err = s.CountDCRClients(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), count, "an expired client must not be counted")
}

// TestMemoryStorage_RenewClientTTL pins the renewal edge cases. Expiry
// behaviour is covered by TestMemoryStorage_ClientExpiry.
func TestMemoryStorage_RenewClientTTL(t *testing.T) {
	t.Parallel()

	t.Run("non-DCR-issued client is a no-op", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			client := &mockClient{id: "public-client", public: true}
			require.NoError(t, s.RegisterClient(ctx, client))
			require.NoError(t, s.RenewClientTTL(ctx, client))
			retrieved, err := s.GetClient(ctx, "public-client")
			require.NoError(t, err)
			assert.Equal(t, "public-client", retrieved.GetID())
		})
	})

	t.Run("absent client is a no-op", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.RenewClientTTL(ctx, dcrClient(t, "never-registered")))
		})
	})

	t.Run("nil client is a no-op", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.RenewClientTTL(ctx, nil))
		})
	})
}

func TestMemoryStorage_ClientAssertionJWT(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		setup   func(context.Context, *MemoryStorage)
		jti     string
		wantErr error
	}{
		{"unknown JTI is valid", nil, "unknown-jti", nil},
		{"known JTI is invalid", func(ctx context.Context, s *MemoryStorage) {
			_ = s.SetClientAssertionJWT(ctx, "test-jti", time.Now().Add(time.Minute))
		}, "test-jti", fosite.ErrJTIKnown},
		{"refused past deadline leaves jti reserved", func(ctx context.Context, s *MemoryStorage) {
			_ = s.ClientAssertionJWTValid(ctx, "past-jti")
			_ = s.SetClientAssertionJWT(ctx, "past-jti", time.Now().Add(-time.Hour)) // refused
		}, "past-jti", fosite.ErrJTIKnown},
		{"deadline just in the past is refused and leaves jti reserved", func(ctx context.Context, s *MemoryStorage) {
			_ = s.ClientAssertionJWTValid(ctx, "edge-jti")
			_ = s.SetClientAssertionJWT(ctx, "edge-jti", time.Now().Add(-time.Second)) // refused
		}, "edge-jti", fosite.ErrJTIKnown},
		{"JTI stays known until a deadline that is about to pass", func(ctx context.Context, s *MemoryStorage) {
			_ = s.SetClientAssertionJWT(ctx, "grace-jti", time.Now().Add(5*time.Second))
		}, "grace-jti", fosite.ErrJTIKnown},
		{"expired marker is valid", func(_ context.Context, s *MemoryStorage) {
			s.mu.Lock()
			s.clientAssertionJWTs["expired-jti"] = time.Now().Add(-time.Hour)
			s.mu.Unlock()
		}, "expired-jti", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				if tt.setup != nil {
					tt.setup(ctx, s)
				}
				err := s.ClientAssertionJWTValid(ctx, tt.jti)
				if tt.wantErr != nil {
					assert.ErrorIs(t, err, tt.wantErr)
				} else {
					require.NoError(t, err)
				}
			})
		})
	}

	t.Run("excessive lifetime is invalid_client", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.SetClientAssertionJWT(ctx, "long-jti", time.Now().Add(time.Hour))

			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Equal(t, 401, rfcErr.CodeField)
		})
	})

	t.Run("deadline in the past is invalid_client and writes no marker", func(t *testing.T) {
		withStorage(t, func(_ context.Context, s *MemoryStorage) {
			err := s.SetClientAssertionJWT(context.Background(), "bad-jti", time.Now().Add(-time.Hour))

			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Contains(t, rfcErr.HintField, "has expired or has no 'exp'")
			s.mu.RLock()
			_, exists := s.clientAssertionJWTs["bad-jti"]
			s.mu.RUnlock()
			assert.False(t, exists)
		})
	})

	t.Run("the deadline it is given is stored exactly", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			deadline := time.Now().Add(2 * time.Minute)
			require.NoError(t, s.SetClientAssertionJWT(ctx, "exact-jti", deadline))

			s.mu.RLock()
			stored := s.clientAssertionJWTs["exact-jti"]
			s.mu.RUnlock()
			assert.True(t, deadline.Equal(stored), "the backend must not add retention of its own")
		})
	})

	t.Run("deadline cap allows the retention extra", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			maxDeadline := server.ClientAssertionMaxMarkerAhead
			require.NoError(t, s.SetClientAssertionJWT(ctx, "cap-ok-jti", time.Now().Add(maxDeadline-5*time.Second)))

			err := s.SetClientAssertionJWT(ctx, "cap-over-jti", time.Now().Add(maxDeadline+5*time.Second))
			var rfcErr *fosite.RFC6749Error
			require.ErrorAs(t, err, &rfcErr)
			assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
			assert.Contains(t, rfcErr.HintField, "must be at most")
		})
	})

	t.Run("cleanup expired JTIs on valid check", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			s.mu.Lock()
			s.clientAssertionJWTs["old-jti"] = time.Now().Add(-time.Hour)
			s.mu.Unlock()

			// Cleanup now happens in ClientAssertionJWTValid (the atomic
			// reservation checkpoint), not SetClientAssertionJWT, since
			// fosite always calls Valid before Set on every assertion.
			require.NoError(t, s.ClientAssertionJWTValid(ctx, "new-jti"))

			s.mu.RLock()
			_, exists := s.clientAssertionJWTs["old-jti"]
			s.mu.RUnlock()
			assert.False(t, exists, "expired JTI should have been cleaned up")
		})
	})
}

// TestMemoryStorage_ClientAssertionJWT_ConcurrentReplay proves
// ClientAssertionJWTValid's reservation is atomic: of many goroutines
// racing to validate the identical jti, exactly one must observe it as
// unused. Before the reserve-then-confirm fix, fosite's separate
// Valid-then-Set calls let concurrent requests carrying the same assertion
// both pass the check before either recorded it.
func TestMemoryStorage_ClientAssertionJWT_ConcurrentReplay(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		const attempts = 20
		var succeeded atomic.Int32
		var wg sync.WaitGroup
		wg.Add(attempts)
		for range attempts {
			go func() {
				defer wg.Done()
				if err := s.ClientAssertionJWTValid(ctx, "race-jti"); err == nil {
					succeeded.Add(1)
				}
			}()
		}
		wg.Wait()

		assert.Equal(t, int32(1), succeeded.Load(), "exactly one concurrent validator must win the reservation")
	})
}

func TestMemoryStorage_ConsumeAssertionJWT(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		exp := time.Now().Add(time.Hour)
		require.NoError(t, s.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "shared-jti", exp))
		require.ErrorIs(t, s.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "shared-jti", exp), fosite.ErrJTIKnown)

		for _, assertion := range []struct {
			purpose string
			issuer  string
		}{
			{purpose: "client-auth", issuer: "https://issuer.example"},
			{purpose: "jwt-bearer", issuer: "https://other-issuer.example"},
		} {
			require.NoError(t, s.ConsumeAssertionJWT(ctx, assertion.purpose, assertion.issuer, "shared-jti", exp))
		}
	})
}

func TestMemoryStorage_ConsumeAssertionJWT_Expired(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		exp := time.Now().Add(time.Hour)
		const purpose = "jwt-bearer"
		const issuer = "https://issuer.example"
		const jti = "expired-jti"
		require.NoError(t, s.ConsumeAssertionJWT(ctx, purpose, issuer, jti, exp))

		s.mu.Lock()
		s.assertionJWTs[assertionJWTKey{purpose: purpose, issuer: issuer, jti: jti}] = time.Now().Add(-time.Second)
		s.mu.Unlock()

		require.NoError(t, s.ConsumeAssertionJWT(ctx, purpose, issuer, jti, exp))
	})
}

func TestMemoryStorage_ConsumeAssertionJWT_Concurrent(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		const consumers = 32
		var successes atomic.Int32
		errs := make(chan error, consumers)
		var wg sync.WaitGroup
		wg.Add(consumers)
		for range consumers {
			go func() {
				defer wg.Done()
				err := s.ConsumeAssertionJWT(ctx, "jwt-bearer", "https://issuer.example", "concurrent-jti", time.Now().Add(time.Hour))
				if err == nil {
					successes.Add(1)
					return
				}
				if !errors.Is(err, fosite.ErrJTIKnown) {
					errs <- err
				}
			}()
		}

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for concurrent assertion JWT consumers")
		}
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, int32(1), successes.Load())
	})
}

// --- Generic Token Session Tests ---

type tokenSessionOps struct {
	name      string
	tokenType fosite.TokenType
	create    func(context.Context, *MemoryStorage, string, fosite.Requester) error
	get       func(context.Context, *MemoryStorage, string) (fosite.Requester, error)
	delete    func(context.Context, *MemoryStorage, string) error
}

func getTokenSessionTestCases() []tokenSessionOps {
	return []tokenSessionOps{
		{
			name:      "AuthorizeCode",
			tokenType: fosite.AuthorizeCode,
			create: func(ctx context.Context, s *MemoryStorage, sig string, r fosite.Requester) error {
				return s.CreateAuthorizeCodeSession(ctx, sig, r)
			},
			get: func(ctx context.Context, s *MemoryStorage, sig string) (fosite.Requester, error) {
				return s.GetAuthorizeCodeSession(ctx, sig, nil)
			},
			delete: nil, // AuthorizeCode uses invalidation, not deletion
		},
		{
			name:      "AccessToken",
			tokenType: fosite.AccessToken,
			create: func(ctx context.Context, s *MemoryStorage, sig string, r fosite.Requester) error {
				return s.CreateAccessTokenSession(ctx, sig, r)
			},
			get: func(ctx context.Context, s *MemoryStorage, sig string) (fosite.Requester, error) {
				return s.GetAccessTokenSession(ctx, sig, nil)
			},
			delete: func(ctx context.Context, s *MemoryStorage, sig string) error {
				return s.DeleteAccessTokenSession(ctx, sig)
			},
		},
		{
			name:      "RefreshToken",
			tokenType: fosite.RefreshToken,
			create: func(ctx context.Context, s *MemoryStorage, sig string, r fosite.Requester) error {
				return s.CreateRefreshTokenSession(ctx, sig, "access-sig", r)
			},
			get: func(ctx context.Context, s *MemoryStorage, sig string) (fosite.Requester, error) {
				return s.GetRefreshTokenSession(ctx, sig, nil)
			},
			delete: func(ctx context.Context, s *MemoryStorage, sig string) error {
				return s.DeleteRefreshTokenSession(ctx, sig)
			},
		},
		{
			name:      "PKCE",
			tokenType: fosite.AuthorizeCode, // PKCE uses authorize code expiration
			create: func(ctx context.Context, s *MemoryStorage, sig string, r fosite.Requester) error {
				return s.CreatePKCERequestSession(ctx, sig, r)
			},
			get: func(ctx context.Context, s *MemoryStorage, sig string) (fosite.Requester, error) {
				return s.GetPKCERequestSession(ctx, sig, nil)
			},
			delete: func(ctx context.Context, s *MemoryStorage, sig string) error {
				return s.DeletePKCERequestSession(ctx, sig)
			},
		},
	}
}

func TestMemoryStorage_TokenSessions(t *testing.T) {
	t.Parallel()

	for _, tc := range getTokenSessionTestCases() {
		t.Run(tc.name+"/create and get", func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				request := newMockRequester("req-1", testClient())
				require.NoError(t, tc.create(ctx, s, "sig-123", request))
				retrieved, err := tc.get(ctx, s, "sig-123")
				require.NoError(t, err)
				assert.Equal(t, request.GetID(), retrieved.GetID())
			})
		})

		t.Run(tc.name+"/get non-existent", func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				_, err := tc.get(ctx, s, "non-existent")
				requireNotFoundError(t, err)
			})
		})

		if tc.delete != nil {
			t.Run(tc.name+"/delete", func(t *testing.T) {
				withStorage(t, func(ctx context.Context, s *MemoryStorage) {
					request := newMockRequester("req-1", testClient())
					require.NoError(t, tc.create(ctx, s, "to-delete", request))
					require.NoError(t, tc.delete(ctx, s, "to-delete"))
					_, err := tc.get(ctx, s, "to-delete")
					requireNotFoundError(t, err)
				})
			})
		}
	}
}

// testVerifiedUpstream is a complete verified upstream identity shared by the
// memory and Redis storage tests.
var testVerifiedUpstream = authsession.UpstreamSubject{
	Issuer: "https://idp.example.com", Subject: "upstream-sub", StableClaim: "oid", StableValue: "upstream-oid",
}

func TestMemoryStorage_TokenSessionSnapshots(t *testing.T) {
	t.Parallel()

	for _, tc := range getTokenSessionTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				client := &mockClient{id: "client-1", scopes: []string{"openid"}}
				expires := time.Now().Add(time.Hour)
				sess := authsession.New("subject", "upstream-1", client.id, authsession.UserClaims{})
				sess.VerifiedUpstream = testVerifiedUpstream
				sess.SetExpiresAt(tc.tokenType, expires)
				sess.JWTClaims.Extra["profile"] = map[string]any{"roles": []string{"reader"}}
				sess.JWTHeader.Extra["metadata"] = map[string]any{"tags": []string{"original"}}
				request := &fosite.Request{
					ID:                "req-1",
					Client:            client,
					RequestedScope:    fosite.Arguments{"openid", "profile"},
					GrantedScope:      fosite.Arguments{"openid"},
					RequestedAudience: fosite.Arguments{"api-1"},
					GrantedAudience:   fosite.Arguments{"api-1"},
					Form:              url.Values{"state": {"initial"}},
					Session:           sess,
				}
				require.NoError(t, tc.create(ctx, s, "sig-123", request))

				checkSnapshot := func(got fosite.Requester) {
					t.Helper()
					require.NotNil(t, got)
					assert.Equal(t, "req-1", got.GetID())
					assert.Equal(t, fosite.Arguments{"openid", "profile"}, got.GetRequestedScopes())
					assert.Equal(t, fosite.Arguments{"openid"}, got.GetGrantedScopes())
					assert.Equal(t, fosite.Arguments{"api-1"}, got.GetRequestedAudience())
					assert.Equal(t, fosite.Arguments{"api-1"}, got.GetGrantedAudience())
					assert.Equal(t, url.Values{"state": {"initial"}}, got.GetRequestForm())
					assert.Same(t, client, got.GetClient())
					assert.Equal(t, "client-1", got.GetClient().GetID())
					assert.Equal(t, []string{"openid"}, client.scopes)
					require.IsType(t, &authsession.Session{}, got.GetSession())
					storedSession := got.GetSession().(*authsession.Session)
					assert.Equal(t, expires, storedSession.ExpiresAt[tc.tokenType])
					assert.Equal(t, "upstream-1", storedSession.GetIDPSessionID())
					assert.Equal(t, testVerifiedUpstream, storedSession.VerifiedUpstream)
					assert.Equal(t, "upstream-1", storedSession.JWTClaims.Extra[claimnames.TokenSessionIDKey])
					assert.Equal(t, map[string]any{"roles": []string{"reader"}}, storedSession.JWTClaims.Extra["profile"])
					assert.Equal(t, map[string]any{"tags": []string{"original"}}, storedSession.GetJWTHeader().Extra["metadata"])
				}

				request.SetID("changed-source")
				request.RequestedScope[0] = "changed"
				request.GrantedScope[0] = "changed"
				request.RequestedAudience[0] = "changed"
				request.GrantedAudience[0] = "changed"
				request.Form["state"][0] = "changed"
				request.Form.Set("new", "value")
				sess.SetExpiresAt(tc.tokenType, expires.Add(time.Hour))
				sess.SetIDPSessionID("changed-source")
				sess.VerifiedUpstream.StableValue = "changed-source"
				sess.JWTClaims.Extra["profile"].(map[string]any)["roles"].([]string)[0] = "changed"
				sess.GetJWTHeader().Extra["metadata"].(map[string]any)["tags"].([]string)[0] = "changed"

				first, err := tc.get(ctx, s, "sig-123")
				require.NoError(t, err)
				checkSnapshot(first)

				first.SetID("changed-returned")
				first.GetRequestedScopes()[0] = "changed"
				first.GetGrantedScopes()[0] = "changed"
				first.GetRequestedAudience()[0] = "changed"
				first.GetGrantedAudience()[0] = "changed"
				first.GetRequestForm()["state"][0] = "changed"
				first.GetRequestForm().Set("new", "value")
				returnedSession := first.GetSession().(*authsession.Session)
				returnedSession.SetExpiresAt(tc.tokenType, expires.Add(2*time.Hour))
				returnedSession.SetIDPSessionID("changed-returned")
				returnedSession.VerifiedUpstream.StableValue = "changed-returned"
				returnedSession.JWTClaims.Extra["profile"].(map[string]any)["roles"].([]string)[0] = "changed"
				returnedSession.GetJWTHeader().Extra["metadata"].(map[string]any)["tags"].([]string)[0] = "changed"

				second, err := tc.get(ctx, s, "sig-123")
				require.NoError(t, err)
				checkSnapshot(second)
			})
		})
	}
}

// GHSA-3qvw-5c9g-77xx: fosite mutates the session it gets back from storage
// (SetExpiresAt in the authorize-code token handler). Concurrent token requests
// for the same code must each receive their own session, or they race on the
// ExpiresAt map ("fatal error: concurrent map writes").
func TestMemoryStorage_TokenSessions_ConcurrentGetAndMutate(t *testing.T) {
	t.Parallel()

	for _, tc := range getTokenSessionTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				sess := authsession.New("subject", "upstream-1", "client-1", authsession.UserClaims{})
				sess.SetExpiresAt(tc.tokenType, time.Now().Add(time.Hour))
				request := &fosite.Request{ID: "req-1", Client: testClient(), Session: sess}
				require.NoError(t, tc.create(ctx, s, "sig-123", request))

				const workers = 20
				var wg sync.WaitGroup
				errs := make(chan error, workers)
				for i := range workers {
					wg.Go(func() {
						got, err := tc.get(ctx, s, "sig-123")
						if err != nil {
							errs <- err
							return
						}
						// Same writes fosite's HandleTokenEndpointRequest performs.
						got.GetSession().SetExpiresAt(fosite.AccessToken, time.Now().Add(time.Duration(i)*time.Second))
						got.GetSession().SetExpiresAt(fosite.RefreshToken, time.Now().Add(time.Duration(i)*time.Second))
					})
				}
				done := make(chan struct{})
				go func() { wg.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("timeout waiting for goroutines to finish")
				}
				close(errs)
				for err := range errs {
					assert.NoError(t, err)
				}
			})
		})
	}
}

func TestMemoryStorage_AuthorizeCode_ExpiredRejected(t *testing.T) {
	t.Parallel()

	t.Run("expired code is not returned", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			request := newMockRequesterWithExpiration("req-1", testClient(), fosite.AuthorizeCode, time.Now().Add(-time.Second))
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "expired-code", request))

			got, err := s.GetAuthorizeCodeSession(ctx, "expired-code", nil)
			requireNotFoundError(t, err)
			assert.Nil(t, got)
		})
	})

	t.Run("unexpired code is returned", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			request := newMockRequesterWithExpiration("req-1", testClient(), fosite.AuthorizeCode, time.Now().Add(time.Minute))
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "valid-code", request))

			got, err := s.GetAuthorizeCodeSession(ctx, "valid-code", nil)
			require.NoError(t, err)
			assert.Equal(t, "req-1", got.GetID())
		})
	})

	// Reuse detection must win over expiry: fosite revokes the issued tokens only
	// when it sees ErrInvalidatedAuthorizeCode together with the original request.
	t.Run("invalidated code still reports reuse after expiry", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			request := newMockRequesterWithExpiration("req-1", testClient(), fosite.AuthorizeCode, time.Now().Add(-time.Second))
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "used-code", request))
			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "used-code"))

			got, err := s.GetAuthorizeCodeSession(ctx, "used-code", nil)
			require.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
			require.NotNil(t, got)
			assert.Equal(t, "req-1", got.GetID())
		})
	})
}

func TestMemoryStorage_TokenSessionLazyID(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		request := &fosite.Request{}
		require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code", request))
		id := request.GetID()
		require.NotEmpty(t, id)

		first, err := s.GetAuthorizeCodeSession(ctx, "code", nil)
		require.NoError(t, err)
		second, err := s.GetAuthorizeCodeSession(ctx, "code", nil)
		require.NoError(t, err)
		assert.Equal(t, id, first.GetID())
		assert.Equal(t, id, second.GetID())
		assert.Nil(t, first.GetSession())
		assert.Nil(t, first.GetRequestForm())
	})
}

func TestMemoryStorage_AuthorizeCode_InvalidatedSnapshot(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		request := &fosite.Request{ID: "req-1", RequestedScope: fosite.Arguments{"openid"},
			Session: authsession.New("subject", "upstream-1", "", authsession.UserClaims{})}
		require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-123", request))
		request.SetID("changed-source")
		request.RequestedScope[0] = "changed"
		require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-123"))

		first, err := s.GetAuthorizeCodeSession(ctx, "code-123", nil)
		require.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
		require.NotNil(t, first)
		assert.Equal(t, "req-1", first.GetID())
		assert.Equal(t, fosite.Arguments{"openid"}, first.GetRequestedScopes())
		first.SetID("changed-returned")
		first.GetRequestedScopes()[0] = "changed"

		second, err := s.GetAuthorizeCodeSession(ctx, "code-123", nil)
		require.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
		require.NotNil(t, second)
		assert.Equal(t, "req-1", second.GetID())
		assert.Equal(t, fosite.Arguments{"openid"}, second.GetRequestedScopes())
	})
}

func TestMemoryStorage_AuthorizeCode_Invalidation(t *testing.T) {
	t.Parallel()
	t.Run("invalidate code", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			request := newMockRequester("req-1", testClient())
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-123", request))
			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-123"))

			retrieved, err := s.GetAuthorizeCodeSession(ctx, "code-123", nil)
			require.Error(t, err)
			assert.ErrorIs(t, err, fosite.ErrInvalidatedAuthorizeCode)
			assert.NotNil(t, retrieved, "must return request with invalidated error")
		})
	})

	t.Run("invalidate non-existent code", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.InvalidateAuthorizeCodeSession(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})
}

func TestMemoryStorage_AccessToken_DeleteNonExistent(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		err := s.DeleteAccessTokenSession(ctx, "non-existent")
		requireNotFoundError(t, err)
	})
}

func TestMemoryStorage_RotateRefreshToken(t *testing.T) {
	t.Parallel()
	t.Run("rotate deletes access tokens and reports not found inside the window", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			client := testClient()
			request := newMockRequester("request-123", client)

			require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "access-sig", request))
			require.NoError(t, s.CreateAccessTokenSession(ctx, "access-sig", request))
			require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig"))

			_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
			requireNotFoundError(t, err)
			assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
			_, err = s.GetAccessTokenSession(ctx, "access-sig", nil)
			requireNotFoundError(t, err)
		})
	})

	t.Run("rotate non-existent token fails with a serialization failure", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.RotateRefreshToken(ctx, "non-existent", "non-existent")
			require.ErrorIs(t, err, fosite.ErrSerializationFailure)
		})
	})
}

// newRotatedMemoryStorage returns a clocked store holding a refresh token
// "refresh-sig" of request "request-123" that has just been rotated.
func newRotatedMemoryStorage(t *testing.T) (*MemoryStorage, *manualClock) {
	t.Helper()
	s, clock := newClockedMemoryStorage(t, 0)
	ctx := t.Context()
	request := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig", "access-sig", request))
	require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig"))
	return s, clock
}

func TestMemoryStorage_RotatedRefreshToken_Reuse(t *testing.T) {
	t.Parallel()

	t.Run("not found inside the window, reuse after it", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)

		clock.Advance(recentRotationWindow - time.Millisecond)
		_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
		requireNotFoundError(t, err)
		assert.NotErrorIs(t, err, fosite.ErrInactiveToken)

		clock.Advance(time.Millisecond)
		got, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
		require.ErrorIs(t, err, fosite.ErrInactiveToken)
		require.NotNil(t, got)
		assert.Equal(t, "request-123", got.GetID())
	})

	t.Run("second rotate fails and keeps the winner's access tokens", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, _ := newRotatedMemoryStorage(t)
		winner := newMockRequester("request-123", testClient())
		require.NoError(t, s.CreateAccessTokenSession(ctx, "winner-access", winner))

		err := s.RotateRefreshToken(ctx, "request-123", "refresh-sig")
		require.ErrorIs(t, err, fosite.ErrSerializationFailure)

		_, err = s.GetAccessTokenSession(ctx, "winner-access", nil)
		require.NoError(t, err)
	})

	t.Run("rotate after revocation fails", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, _ := newClockedMemoryStorage(t, 0)
		request := newMockRequester("request-9", testClient())
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "sig-9", "", request))
		require.NoError(t, s.RevokeRefreshToken(ctx, "request-9"))

		err := s.RotateRefreshToken(ctx, "request-9", "sig-9")
		require.ErrorIs(t, err, fosite.ErrSerializationFailure)
	})

	t.Run("delete on a tombstone returns nil and keeps it", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(recentRotationWindow)

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

		_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
		require.ErrorIs(t, err, fosite.ErrInactiveToken)
	})

	t.Run("delete without a live row or tombstone is not found", func(t *testing.T) {
		t.Parallel()
		s, _ := newClockedMemoryStorage(t, 0)
		requireNotFoundError(t, s.DeleteRefreshTokenSession(t.Context(), "unknown"))
	})

	t.Run("expired tombstone is not found and swept", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(2 * time.Hour)

		_, err := s.GetRefreshTokenSession(ctx, "refresh-sig", nil)
		requireNotFoundError(t, err)
		requireNotFoundError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

		// cleanupExpired reads the wall clock, so age the entry instead.
		s.mu.Lock()
		s.rotatedRefreshTokens["refresh-sig"].expiresAt = time.Now().Add(-time.Minute)
		s.mu.Unlock()
		s.cleanupExpired()
		s.mu.RLock()
		defer s.mu.RUnlock()
		assert.Empty(t, s.rotatedRefreshTokens)
	})

	t.Run("32 concurrent rotations have exactly one winner", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, _ := newClockedMemoryStorage(t, 0)
		request := newMockRequester("request-race", testClient())
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "race-sig", "", request))

		const racers = 32
		var wins, losses atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range racers {
			wg.Go(func() {
				<-start
				err := s.RotateRefreshToken(ctx, "request-race", "race-sig")
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, fosite.ErrSerializationFailure):
					losses.Add(1)
				}
			})
		}
		close(start)
		waitOrFail(t, &wg, "concurrent rotations did not finish")

		assert.Equal(t, int32(1), wins.Load())
		assert.Equal(t, int32(racers-1), losses.Load())
	})
}

// TestMemoryStorage_RotatedRefreshToken_ReuseWarnedOnce does not run in
// parallel: it swaps the global slog default.
//
//nolint:paralleltest // captures the process-global slog default
func TestMemoryStorage_RotatedRefreshToken_ReuseWarnedOnce(t *testing.T) {
	logs := captureSlog(t)
	ctx := t.Context()
	s, clock := newRotatedMemoryStorage(t)
	clock.Advance(recentRotationWindow)

	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	require.Len(t, logs.warnsFor(testClient().GetID()), 1, "the first delete reports the reuse")
	assert.Equal(t, "request-123", logs.warnsFor(testClient().GetID())[0]["request_id"])

	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
	assert.Len(t, logs.warnsFor(testClient().GetID()), 1, "replays must not warn again")

	// A second rotated token of the same grant is the same reuse.
	request := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "refresh-sig-2", "", request))
	require.NoError(t, s.RotateRefreshToken(ctx, "request-123", "refresh-sig-2"))
	clock.Advance(recentRotationWindow)
	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig-2"))
	assert.Len(t, logs.warnsFor(testClient().GetID()), 1, "one warning per grant")
}

func TestMemoryStorage_RevokedGrant(t *testing.T) {
	t.Parallel()

	t.Run("successor stored after the revocation is refused on first use", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(recentRotationWindow)

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
		successor := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", successor))

		got, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		require.ErrorIs(t, err, fosite.ErrInactiveToken)
		require.NotNil(t, got)
		assert.Equal(t, "request-123", got.GetID())

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "successor-sig"))
		_, err = s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		requireNotFoundError(t, err)
	})

	t.Run("a token stored in the gap is removed when the successor is refused", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(recentRotationWindow)

		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))
		require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
		require.NoError(t, s.RevokeAccessToken(ctx, "request-123"))

		request := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", request))
		require.NoError(t, s.CreateAccessTokenSession(ctx, "gap-access-sig", request))

		_, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		require.ErrorIs(t, err, fosite.ErrInactiveToken)
		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "successor-sig"))
		require.NoError(t, s.RevokeRefreshToken(ctx, "request-123"))
		require.NoError(t, s.RevokeAccessToken(ctx, "request-123"))

		_, err = s.GetAccessTokenSession(ctx, "gap-access-sig", nil)
		requireNotFoundError(t, err)
		_, err = s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		requireNotFoundError(t, err)
	})

	t.Run("a different grant is unaffected", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(recentRotationWindow)
		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

		other := newMockRequesterWithExpiration("request-456", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "other-sig", "", other))

		got, err := s.GetRefreshTokenSession(ctx, "other-sig", nil)
		require.NoError(t, err)
		assert.Equal(t, "request-456", got.GetID())
	})

	t.Run("marker lives as designed and is swept", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, clock := newRotatedMemoryStorage(t)
		clock.Advance(recentRotationWindow)
		require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

		s.mu.RLock()
		expiresAt, ok := s.revokedGrants["request-123"]
		s.mu.RUnlock()
		require.True(t, ok)
		assert.Equal(t, clock.Now().Add(revokedGrantTTL), expiresAt)

		// The successor row expires an hour from now, well before the clock
		// advance below. GetRefreshTokenSession does not check row expiry, so
		// only the marker decides the outcome here.
		successor := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
		require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", successor))
		clock.Advance(revokedGrantTTL + time.Second)
		_, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
		require.NoError(t, err, "an expired marker no longer refuses")

		// cleanupExpired reads the wall clock, so age the entry instead.
		s.mu.Lock()
		s.revokedGrants["request-123"] = time.Now().Add(-time.Minute)
		s.mu.Unlock()
		s.cleanupExpired()
		s.mu.RLock()
		defer s.mu.RUnlock()
		assert.Empty(t, s.revokedGrants)
	})
}

func TestMemoryStorage_RotatedRefreshToken_EmptyRequestID(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clock := newClockedMemoryStorage(t, 0)
	request := newMockRequester("", testClient())
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "empty-sig", "", request))
	require.NoError(t, s.RotateRefreshToken(ctx, "", "empty-sig"))
	clock.Advance(recentRotationWindow)

	got, err := s.GetRefreshTokenSession(ctx, "empty-sig", nil)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotErrorIs(t, err, fosite.ErrInactiveToken)
	assert.NotErrorIs(t, err, fosite.ErrNotFound)

	require.Error(t, s.DeleteRefreshTokenSession(ctx, "empty-sig"))
}

// --- Upstream Token Tests ---

func TestMemoryStorage_UpstreamTokens(t *testing.T) {
	t.Parallel()
	t.Run("store and get", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			tokens := &UpstreamTokens{
				AccessToken: "upstream-access", RefreshToken: "upstream-refresh", IDToken: "upstream-id",
				ExpiresAt: time.Now().Add(time.Hour), UserID: "user-123", ClientID: "test-client-id",
			}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-123", "provider-a", tokens))

			retrieved, err := s.GetUpstreamTokens(ctx, "session-123", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, tokens.AccessToken, retrieved.AccessToken)
			assert.Equal(t, tokens.RefreshToken, retrieved.RefreshToken)
			assert.Equal(t, tokens.UserID, retrieved.UserID)
			assert.Equal(t, tokens.ClientID, retrieved.ClientID)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetUpstreamTokens(ctx, "non-existent", "provider-a")
			requireNotFoundError(t, err)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "to-delete", "provider-a", &UpstreamTokens{AccessToken: "test"}))
			require.NoError(t, s.DeleteUpstreamTokens(ctx, "to-delete"))
			_, err := s.GetUpstreamTokens(ctx, "to-delete", "provider-a")
			requireNotFoundError(t, err)
		})
	})

	t.Run("overwrite existing tokens", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{AccessToken: "token-1", UserID: "user1"}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{AccessToken: "token-2", UserID: "user2"}))

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "token-2", retrieved.AccessToken)
			assert.Equal(t, "user2", retrieved.UserID)
		})
	})

	t.Run("get expired tokens returns ErrExpired with token data", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "expired", "provider-a", &UpstreamTokens{
				AccessToken:  "expired-token",
				RefreshToken: "refresh-token",
				ExpiresAt:    time.Now().Add(-time.Hour),
			}))
			assert.Equal(t, 1, s.Stats().UpstreamTokens)

			retrieved, err := s.GetUpstreamTokens(ctx, "expired", "provider-a")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrExpired)
			// Tokens should be returned alongside ErrExpired for refresh purposes
			require.NotNil(t, retrieved)
			assert.Equal(t, "expired-token", retrieved.AccessToken)
			assert.Equal(t, "refresh-token", retrieved.RefreshToken)
		})
	})

	t.Run("multi-provider store and get", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			tokensA := &UpstreamTokens{AccessToken: "access-a", RefreshToken: "refresh-a", ExpiresAt: time.Now().Add(time.Hour)}
			tokensB := &UpstreamTokens{AccessToken: "access-b", RefreshToken: "refresh-b", ExpiresAt: time.Now().Add(time.Hour)}

			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", tokensA))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", tokensB))

			retrievedA, err := s.GetUpstreamTokens(ctx, "session-1", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "access-a", retrievedA.AccessToken)

			retrievedB, err := s.GetUpstreamTokens(ctx, "session-1", "provider-b")
			require.NoError(t, err)
			assert.Equal(t, "access-b", retrievedB.AccessToken)
		})
	})

	t.Run("cross-provider isolation", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			tokensA := &UpstreamTokens{AccessToken: "access-a", ExpiresAt: time.Now().Add(time.Hour)}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", tokensA))

			// Provider B should not be affected by provider A's data
			_, err := s.GetUpstreamTokens(ctx, "session-1", "provider-b")
			requireNotFoundError(t, err)

			// Store provider B and verify provider A is unchanged
			tokensB := &UpstreamTokens{AccessToken: "access-b", ExpiresAt: time.Now().Add(time.Hour)}
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", tokensB))

			retrievedA, err := s.GetUpstreamTokens(ctx, "session-1", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "access-a", retrievedA.AccessToken)
		})
	})

	t.Run("GetAllUpstreamTokens with two providers", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			tokensA := &UpstreamTokens{AccessToken: "access-a", ExpiresAt: time.Now().Add(time.Hour)}
			tokensB := &UpstreamTokens{AccessToken: "access-b", ExpiresAt: time.Now().Add(time.Hour)}

			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", tokensA))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", tokensB))

			all, err := s.GetAllUpstreamTokens(ctx, "session-1")
			require.NoError(t, err)
			assert.Len(t, all, 2)
			assert.Equal(t, "access-a", all["provider-a"].AccessToken)
			assert.Equal(t, "access-b", all["provider-b"].AccessToken)
		})
	})

	t.Run("GetAllUpstreamTokens unknown session", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			all, err := s.GetAllUpstreamTokens(ctx, "unknown-session")
			require.NoError(t, err)
			assert.Empty(t, all)
		})
	})

	t.Run("GetAllUpstreamTokens includes expired tokens", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", &UpstreamTokens{
				AccessToken:  "expired-access",
				RefreshToken: "expired-refresh",
				ExpiresAt:    time.Now().Add(-time.Hour),
			}))

			all, err := s.GetAllUpstreamTokens(ctx, "session-1")
			require.NoError(t, err)
			require.Len(t, all, 1)
			assert.Equal(t, "expired-access", all["provider-a"].AccessToken)
			assert.Equal(t, "expired-refresh", all["provider-a"].RefreshToken)
		})
	})

	t.Run("session delete wipes all providers", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", &UpstreamTokens{AccessToken: "a"}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", &UpstreamTokens{AccessToken: "b"}))
			assert.Equal(t, 2, s.Stats().UpstreamTokens)

			require.NoError(t, s.DeleteUpstreamTokens(ctx, "session-1"))

			_, err := s.GetUpstreamTokens(ctx, "session-1", "provider-a")
			requireNotFoundError(t, err)
			_, err = s.GetUpstreamTokens(ctx, "session-1", "provider-b")
			requireNotFoundError(t, err)
			assert.Equal(t, 0, s.Stats().UpstreamTokens)
		})
	})

	t.Run("empty providerName returns error for Store", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.StoreUpstreamTokens(ctx, "session-1", "", &UpstreamTokens{AccessToken: "test"})
			require.Error(t, err)
			assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
		})
	})

	t.Run("empty providerName returns error for Get", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetUpstreamTokens(ctx, "session-1", "")
			require.Error(t, err)
			assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
		})
	})

	t.Run("expired entry cleanup", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// Store a single provider with an already-expired storage TTL
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", &UpstreamTokens{
				AccessToken: "test",
				ExpiresAt:   time.Now().Add(-DefaultRefreshTokenTTL - time.Hour),
			}))

			// Verify the entry exists
			assert.Equal(t, 1, s.Stats().UpstreamTokens, "entry should exist before cleanup")

			// Run cleanup to expire the entry
			s.cleanupExpired()

			// Verify the entry is cleaned up
			assert.Equal(t, 0, s.Stats().UpstreamTokens, "expired entry should be cleaned up")
		})
	})
}

// TestMemoryStorage_CompareAndSwapUpstreamTokens exercises the coordination
// primitive for redeeming a single-use, rotating upstream refresh
// token safely: a write only lands if the caller's expected refresh token
// still matches what is currently stored.
func TestMemoryStorage_CompareAndSwapUpstreamTokens(t *testing.T) {
	t.Parallel()

	t.Run("matching expected value writes and returns nil", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "old-access", RefreshToken: "old-refresh",
			}))

			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "new-access", RefreshToken: "new-refresh",
			})
			require.NoError(t, err)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "new-access", retrieved.AccessToken)
			assert.Equal(t, "new-refresh", retrieved.RefreshToken)
		})
	})

	t.Run("stale expected value returns ErrConcurrentRefresh and leaves the row untouched", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "winner-access", RefreshToken: "winner-refresh",
			}))

			// A loser redeemed "old-refresh" (the value before the winner's write
			// above) and now tries to persist its own rotation.
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "loser-access", RefreshToken: "loser-refresh",
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "winner-access", retrieved.AccessToken,
				"the winner's write must survive a losing CAS attempt")
			assert.Equal(t, "winner-refresh", retrieved.RefreshToken)
		})
	})

	t.Run("does not resurrect a row deleted between read and write", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "old-access", RefreshToken: "old-refresh",
			}))

			// Simulates a logout (or TTL eviction) racing a refresh: the row is
			// gone by the time the refresher's redemption tries to persist.
			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session", "provider-a"))

			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "old-refresh", &UpstreamTokens{
				AccessToken: "redeemed-access", RefreshToken: "redeemed-refresh",
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh,
				"CAS must refuse to write over an absent row rather than resurrect it "+
					"(unlike StoreUpstreamTokens, which would happily recreate it)")

			_, err = s.GetUpstreamTokens(ctx, "session", "provider-a")
			requireNotFoundError(t, err)
		})
	})

	t.Run("empty expected value matches an absent row - first write succeeds", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "", &UpstreamTokens{
				AccessToken: "first-access", RefreshToken: "first-refresh",
			})
			require.NoError(t, err)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "first-access", retrieved.AccessToken)
		})
	})

	t.Run("empty expected value against an already-populated row returns ErrConcurrentRefresh", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session", "provider-a", &UpstreamTokens{
				AccessToken: "existing-access", RefreshToken: "existing-refresh",
			}))

			// "" must never be usable to silently overwrite a row that already
			// carries a non-empty refresh token. ("" also matches a present row
			// whose RefreshToken is itself empty, or a nil-tokens row - this test
			// pins only the has-a-real-refresh-token case, which must be rejected.)
			err := s.CompareAndSwapUpstreamTokens(ctx, "session", "provider-a", "", &UpstreamTokens{
				AccessToken: "attacker-access", RefreshToken: "attacker-refresh",
			})
			require.ErrorIs(t, err, ErrConcurrentRefresh)

			retrieved, err := s.GetUpstreamTokens(ctx, "session", "provider-a")
			require.NoError(t, err)
			assert.Equal(t, "existing-access", retrieved.AccessToken,
				"the existing row must survive a mismatched empty-expected CAS attempt")
		})
	})

	t.Run("empty session ID or provider name is rejected", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			assert.Error(t, s.CompareAndSwapUpstreamTokens(ctx, "", "provider-a", "", &UpstreamTokens{}))
			assert.Error(t, s.CompareAndSwapUpstreamTokens(ctx, "session", "", "", &UpstreamTokens{}))
		})
	})
}

func TestMemoryStorage_GetLatestUpstreamTokensForUser(t *testing.T) {
	t.Parallel()

	t.Run("no_match", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("one_match_returns_deep_copy", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-1",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-1", got.RefreshToken)

			// Mutate the returned copy and confirm the stored value is unchanged.
			got.RefreshToken = "mutated"
			got2, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			assert.Equal(t, "rt-1", got2.RefreshToken, "stored row must be unaffected by mutation of returned copy")
		})
	})

	t.Run("multiple_sessions_pick_latest_expires_at", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now()
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-1h",
				ExpiresAt:    now.Add(time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-2", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-2h",
				ExpiresAt:    now.Add(2 * time.Hour),
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-3", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-3h",
				ExpiresAt:    now.Add(3 * time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			assert.Equal(t, "rt-3h", got.RefreshToken)
		})
	})

	t.Run("different_user_not_matched", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID: "prov-X",
				UserID:     "user-B",
				ExpiresAt:  time.Now().Add(time.Hour),
			}))

			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("different_provider_not_matched", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// The lookup filters on the stored UpstreamTokens.ProviderID field,
			// not the map key. StoreUpstreamTokens copies the field from the
			// input struct, so they always match here.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-Y", &UpstreamTokens{
				ProviderID: "prov-Y",
				UserID:     "user-A",
				ExpiresAt:  time.Now().Add(time.Hour),
			}))

			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("tolerate_access_token_expired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// ExpiresAt is 1h in the past (access token expired), but the storage TTL
			// is ExpiresAt + DefaultRefreshTokenTTL which is still in the future,
			// so the cleanup loop has not swept this row yet.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-expired-at",
				ExpiresAt:    time.Now().Add(-time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "rt-expired-at", got.RefreshToken)
		})
	})

	t.Run("zero_expires_at_wins_over_nonzero", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// Row with zero ExpiresAt — providers like Slack and GitHub OAuth Apps
			// genuinely never expire; treated as "alive forever" by IsExpired.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero",
				ExpiresAt:    time.Time{},
			}))
			// Row with a real ExpiresAt in the future.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-nonzero", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-nonzero",
				ExpiresAt:    time.Now().Add(time.Hour),
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			assert.Equal(t, "rt-zero", got.RefreshToken)
		})
	})

	t.Run("two_zero_expires_at_rows", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// Both rows have zero ExpiresAt. Go's map iteration is randomized so
			// we only assert that one of the two is returned.
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero-1", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero-1",
				ExpiresAt:    time.Time{},
			}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-zero-2", "prov-X", &UpstreamTokens{
				ProviderID:   "prov-X",
				UserID:       "user-A",
				RefreshToken: "rt-zero-2",
				ExpiresAt:    time.Time{},
			}))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Contains(t, []string{"rt-zero-1", "rt-zero-2"}, got.RefreshToken)
		})
	})

	t.Run("empty_user_id", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetLatestUpstreamTokensForUser(ctx, "", "prov-X")
			require.Error(t, err)
			require.ErrorIs(t, err, fosite.ErrInvalidRequest)
		})
	})

	t.Run("empty_provider_id", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "")
			require.Error(t, err)
			require.ErrorIs(t, err, fosite.ErrInvalidRequest)
		})
	})

	t.Run("returns_all_fields_round_trip", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now().Truncate(time.Second)
			fixture := UpstreamTokens{
				ProviderID:       "prov-X",
				AccessToken:      "access-tok",
				RefreshToken:     "refresh-tok",
				IDToken:          "id-tok",
				ExpiresAt:        now.Add(time.Hour),
				SessionExpiresAt: now.Add(2 * time.Hour),
				UserID:           "user-A",
				UpstreamSubject:  "sub-upstream",
				ClientID:         "client-1",
			}

			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-rt", "prov-X", &fixture))

			got, err := s.GetLatestUpstreamTokensForUser(ctx, "user-A", "prov-X")
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, fixture, *got)
		})
	})

	t.Run("DeleteUpstreamTokensForProvider leaves sibling intact", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-a", &UpstreamTokens{AccessToken: "a"}))
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-1", "provider-b", &UpstreamTokens{AccessToken: "b"}))

			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "session-1", "provider-a"))

			_, err := s.GetUpstreamTokens(ctx, "session-1", "provider-a")
			requireNotFoundError(t, err)

			got, err := s.GetUpstreamTokens(ctx, "session-1", "provider-b")
			require.NoError(t, err)
			assert.Equal(t, "b", got.AccessToken)

			all, err := s.GetAllUpstreamTokens(ctx, "session-1")
			require.NoError(t, err)
			assert.Len(t, all, 1)
		})
	})

	t.Run("DeleteUpstreamTokensForProvider absent row is non-fatal", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.DeleteUpstreamTokensForProvider(ctx, "no-such-session", "provider-a"))
		})
	})
}

// --- Pending Authorization Tests ---

func TestMemoryStorage_PendingAuthorization(t *testing.T) {
	t.Parallel()
	makePending := func(state string) *PendingAuthorization {
		return &PendingAuthorization{
			ClientID: "test-client", RedirectURI: "https://example.com/callback",
			State: "client-state", PKCEChallenge: "challenge", PKCEMethod: "S256",
			Scopes: []string{"openid", "profile"}, Resource: "https://api.example.com",
			ConsentStage: ConsentStageApproved, InternalState: state,
			UpstreamPKCEVerifier: "verifier", UpstreamNonce: "nonce",
			BrowserBindingHash: "binding-hash",
			SingleLeg:          true, ChainUpstreams: []string{"provider-1", "provider-2"},
			VerifiedUpstream: testVerifiedUpstream,
			CreatedAt:        time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			pending := makePending("internal-state")
			require.NoError(t, s.StorePendingAuthorization(ctx, "internal-state", pending))

			retrieved, err := s.LoadPendingAuthorization(ctx, "internal-state")
			require.NoError(t, err)
			assert.Equal(t, pending.ClientID, retrieved.ClientID)
			assert.Equal(t, pending.PKCEChallenge, retrieved.PKCEChallenge)
			assert.Equal(t, pending.Scopes, retrieved.Scopes)
			assert.Equal(t, pending.Resource, retrieved.Resource)
			assert.Equal(t, pending.ConsentStage, retrieved.ConsentStage)
			assert.Equal(t, pending.BrowserBindingHash, retrieved.BrowserBindingHash)
			assert.Equal(t, pending.SingleLeg, retrieved.SingleLeg)
			assert.Equal(t, pending.ChainUpstreams, retrieved.ChainUpstreams)
			assert.Equal(t, pending.VerifiedUpstream, retrieved.VerifiedUpstream)
		})
	})

	t.Run("connect target round trip", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			pending := makePending("connect-state")
			pending.Connect = &ConnectTarget{Provider: "github"}
			require.NoError(t, s.StorePendingAuthorization(ctx, "connect-state", pending))
			pending.Connect.Provider = "mutated-by-caller"

			retrieved, err := s.LoadPendingAuthorization(ctx, "connect-state")
			require.NoError(t, err)
			require.NotNil(t, retrieved.Connect)
			assert.Equal(t, "github", retrieved.Connect.Provider)
			retrieved.Connect.Provider = "mutated-after-load"
			again, err := s.LoadPendingAuthorization(ctx, "connect-state")
			require.NoError(t, err)
			assert.Equal(t, "github", again.Connect.Provider)

			require.NoError(t, s.StorePendingAuthorization(ctx, "plain-state", makePending("plain-state")))
			plain, err := s.LoadPendingAuthorization(ctx, "plain-state")
			require.NoError(t, err)
			assert.Nil(t, plain.Connect)
		})
	})

	t.Run("re-store retains original deadline", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			pending := makePending("near-deadline")
			pending.CreatedAt = time.Now().Add(-DefaultPendingAuthorizationTTL + 3*time.Second)
			deadline := pending.CreatedAt.Add(DefaultPendingAuthorizationTTL)
			require.NoError(t, s.StorePendingAuthorization(ctx, "near-deadline", pending))
			require.NoError(t, s.StorePendingAuthorization(ctx, "near-deadline", pending))
			assert.Equal(t, deadline, s.pendingAuthorizations["near-deadline"].expiresAt)

			pending.CreatedAt = time.Now().Add(-DefaultPendingAuthorizationTTL - time.Second)
			require.ErrorIs(t, s.StorePendingAuthorization(ctx, "near-deadline", pending), ErrExpired)
			assert.Equal(t, deadline, s.pendingAuthorizations["near-deadline"].expiresAt)
			s.mu.Lock()
			s.pendingAuthorizations["near-deadline"].expiresAt = time.Now().Add(-time.Second)
			s.mu.Unlock()
			_, err := s.LoadPendingAuthorization(ctx, "near-deadline")
			require.ErrorIs(t, err, ErrExpired)
		})
	})

	t.Run("missing creation time is expired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.ErrorIs(t, s.StorePendingAuthorization(ctx, "missing-time", &PendingAuthorization{}), ErrExpired)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.LoadPendingAuthorization(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})

	t.Run("load expired returns ErrExpired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingAuthorization(ctx, "expired-state", makePending("expired-state")))

			s.mu.Lock()
			if entry, ok := s.pendingAuthorizations["expired-state"]; ok {
				entry.expiresAt = time.Now().Add(-time.Hour)
			}
			s.mu.Unlock()

			retrieved, err := s.LoadPendingAuthorization(ctx, "expired-state")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrExpired)
			assert.Nil(t, retrieved)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingAuthorization(ctx, "to-delete", makePending("to-delete")))
			require.NoError(t, s.DeletePendingAuthorization(ctx, "to-delete"))
			_, err := s.LoadPendingAuthorization(ctx, "to-delete")
			requireNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.DeletePendingAuthorization(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})
}

func TestMemoryStorage_PendingDeviceLogin(t *testing.T) {
	t.Parallel()
	makePending := func() *PendingDeviceLogin {
		return &PendingDeviceLogin{
			DeviceCode: "device-code", UserCode: "USER-CODE",
			UpstreamPKCEVerifier: "verifier", UpstreamNonce: "nonce",
			BrowserBindingHash:   "binding-hash",
			UpstreamProviderName: "provider-1", CreatedAt: time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			pending := makePending()
			require.NoError(t, s.StorePendingDeviceLogin(ctx, "state-1", pending))

			retrieved, err := s.LoadPendingDeviceLogin(ctx, "state-1")
			require.NoError(t, err)
			assert.Equal(t, pending.DeviceCode, retrieved.DeviceCode)
			assert.Equal(t, pending.UserCode, retrieved.UserCode)
			assert.Equal(t, pending.UpstreamPKCEVerifier, retrieved.UpstreamPKCEVerifier)
			assert.Equal(t, pending.UpstreamNonce, retrieved.UpstreamNonce)
			assert.Equal(t, pending.BrowserBindingHash, retrieved.BrowserBindingHash)
			assert.Equal(t, pending.UpstreamProviderName, retrieved.UpstreamProviderName)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.LoadPendingDeviceLogin(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})

	t.Run("load expired returns ErrExpired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingDeviceLogin(ctx, "expired-state", makePending()))

			s.mu.Lock()
			if entry, ok := s.pendingDeviceLogins["expired-state"]; ok {
				entry.expiresAt = time.Now().Add(-time.Hour)
			}
			s.mu.Unlock()

			retrieved, err := s.LoadPendingDeviceLogin(ctx, "expired-state")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrExpired)
			assert.Nil(t, retrieved)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingDeviceLogin(ctx, "to-delete", makePending()))
			require.NoError(t, s.DeletePendingDeviceLogin(ctx, "to-delete"))
			_, err := s.LoadPendingDeviceLogin(ctx, "to-delete")
			requireNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.DeletePendingDeviceLogin(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})
}

func TestMemoryStorage_PendingDeviceConfirmation(t *testing.T) {
	t.Parallel()
	makePending := func() *PendingDeviceConfirmation {
		return &PendingDeviceConfirmation{
			DeviceCode: "device-code", UserCode: "USER-CODE",
			ResolvedUserID: "user-1", ResolvedUserName: "Ada Lovelace",
			ResolvedUserEmail: "ada@example.com",
			VerifiedUpstream:  testVerifiedUpstream,
			CreatedAt:         time.Now(),
		}
	}

	t.Run("store and load", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			pending := makePending()
			require.NoError(t, s.StorePendingDeviceConfirmation(ctx, "token-1", pending))

			retrieved, err := s.LoadPendingDeviceConfirmation(ctx, "token-1")
			require.NoError(t, err)
			assert.Equal(t, pending.DeviceCode, retrieved.DeviceCode)
			assert.Equal(t, pending.UserCode, retrieved.UserCode)
			assert.Equal(t, pending.ResolvedUserID, retrieved.ResolvedUserID)
			assert.Equal(t, pending.ResolvedUserName, retrieved.ResolvedUserName)
			assert.Equal(t, pending.ResolvedUserEmail, retrieved.ResolvedUserEmail)
			assert.Equal(t, pending.VerifiedUpstream, retrieved.VerifiedUpstream)
		})
	})

	t.Run("load non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.LoadPendingDeviceConfirmation(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})

	t.Run("load expired returns ErrExpired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingDeviceConfirmation(ctx, "expired-token", makePending()))

			s.mu.Lock()
			if entry, ok := s.pendingDeviceConfirmations["expired-token"]; ok {
				entry.expiresAt = time.Now().Add(-time.Hour)
			}
			s.mu.Unlock()

			retrieved, err := s.LoadPendingDeviceConfirmation(ctx, "expired-token")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrExpired)
			assert.Nil(t, retrieved)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StorePendingDeviceConfirmation(ctx, "to-delete", makePending()))
			require.NoError(t, s.DeletePendingDeviceConfirmation(ctx, "to-delete"))
			_, err := s.LoadPendingDeviceConfirmation(ctx, "to-delete")
			requireNotFoundError(t, err)
		})
	})

	t.Run("delete non-existent returns error", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.DeletePendingDeviceConfirmation(ctx, "non-existent")
			requireNotFoundError(t, err)
		})
	})
}

func TestMemoryStorage_DeviceCode(t *testing.T) {
	t.Parallel()

	makeDevice := func(deviceCode, userCode string) *DeviceRequest {
		return &DeviceRequest{
			DeviceCode: deviceCode,
			UserCode:   userCode,
			ClientID:   "test-client",
			Scopes:     []string{"openid", "profile"},
			Audience:   []string{"https://api.example.com"},
			Status:     DeviceRequestStatusPending,
			Interval:   5 * time.Second,
			CreatedAt:  time.Now(),
		}
	}

	t.Run("store then load by device_code and by user_code", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			device := makeDevice("device-1", "USER-1")
			require.NoError(t, s.StoreDeviceRequest(ctx, device))

			byDeviceCode, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-1")
			require.NoError(t, err)
			byUserCode, err := s.LoadDeviceRequestByUserCode(ctx, "USER-1")
			require.NoError(t, err)

			assert.Equal(t, byDeviceCode, byUserCode)
			assert.Equal(t, device.ClientID, byDeviceCode.ClientID)
			assert.Equal(t, device.Scopes, byDeviceCode.Scopes)
			assert.Equal(t, device.Audience, byDeviceCode.Audience)
			assert.Equal(t, device.Interval, byDeviceCode.Interval)
		})
	})

	t.Run("duplicate device code returns ErrAlreadyExists", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-dup", "USER-A")))
			err := s.StoreDeviceRequest(ctx, makeDevice("device-dup", "USER-B"))
			require.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("duplicate user code returns ErrAlreadyExists", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-a", "USER-DUP")))
			err := s.StoreDeviceRequest(ctx, makeDevice("device-b", "USER-DUP"))
			require.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("load unknown device code returns ErrNotFound", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "non-existent")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("load unknown user code returns ErrNotFound", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.LoadDeviceRequestByUserCode(ctx, "NON-EXISTENT")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("load after TTL expiry returns ErrExpired", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-expired", "USER-EXPIRED")))

			s.mu.Lock()
			s.deviceRequests["device-expired"].expiresAt = time.Now().Add(-time.Hour)
			s.mu.Unlock()

			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-expired")
			require.ErrorIs(t, err, ErrExpired)

			_, err = s.LoadDeviceRequestByUserCode(ctx, "USER-EXPIRED")
			require.ErrorIs(t, err, ErrExpired)
		})
	})

	t.Run("mark authorized then denied fails with ErrInvalidState", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-auth", "USER-AUTH")))

			require.NoError(t, s.MarkDeviceRequestAuthorized(ctx, "device-auth", DeviceAuthorization{
				UserID: "user-1", UserName: "Alice", UserEmail: "alice@example.com", SessionID: "session-1",
				VerifiedUpstream: testVerifiedUpstream,
			}))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-auth")
			require.NoError(t, err)
			assert.Equal(t, DeviceRequestStatusAuthorized, retrieved.Status)
			assert.Equal(t, "user-1", retrieved.ResolvedUserID)
			assert.Equal(t, "Alice", retrieved.ResolvedUserName)
			assert.Equal(t, "alice@example.com", retrieved.ResolvedUserEmail)
			assert.Equal(t, "session-1", retrieved.SessionID)
			assert.Equal(t, testVerifiedUpstream, retrieved.VerifiedUpstream)

			err = s.MarkDeviceRequestAuthorized(ctx, "device-auth", DeviceAuthorization{
				UserID: "user-2", UserName: "Bob", UserEmail: "bob@example.com", SessionID: "session-2",
			})
			require.ErrorIs(t, err, ErrInvalidState)

			err = s.MarkDeviceRequestDenied(ctx, "device-auth")
			require.ErrorIs(t, err, ErrInvalidState)
		})
	})

	t.Run("mark denied then authorized fails with ErrInvalidState", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-deny", "USER-DENY")))

			require.NoError(t, s.MarkDeviceRequestDenied(ctx, "device-deny"))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-deny")
			require.NoError(t, err)
			assert.Equal(t, DeviceRequestStatusDenied, retrieved.Status)

			err = s.MarkDeviceRequestAuthorized(ctx, "device-deny", DeviceAuthorization{
				UserID: "user-1", UserName: "Alice", UserEmail: "alice@example.com", SessionID: "session-1",
			})
			require.ErrorIs(t, err, ErrInvalidState)
		})
	})

	t.Run("update last polled at", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-poll", "USER-POLL")))

			polledAt := time.Now().Add(time.Second).Truncate(time.Second)
			require.NoError(t, s.UpdateDeviceRequestLastPolledAt(ctx, "device-poll", polledAt))

			retrieved, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-poll")
			require.NoError(t, err)
			assert.True(t, polledAt.Equal(retrieved.LastPolledAt))
		})
	})

	t.Run("delete removes both primary and secondary index", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreDeviceRequest(ctx, makeDevice("device-del", "USER-DEL")))
			require.NoError(t, s.DeleteDeviceRequest(ctx, "device-del"))

			_, err := s.LoadDeviceRequestByDeviceCode(ctx, "device-del")
			require.ErrorIs(t, err, ErrNotFound)

			_, err = s.LoadDeviceRequestByUserCode(ctx, "USER-DEL")
			require.ErrorIs(t, err, ErrNotFound, "must not dangle after the device_code row is gone")
		})
	})

	t.Run("delete non-existent returns ErrNotFound", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.DeleteDeviceRequest(ctx, "non-existent")
			require.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("concurrent store with same user code: exactly one wins", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			var wg sync.WaitGroup
			results := make([]error, 2)
			for i := range results {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					results[idx] = s.StoreDeviceRequest(ctx, makeDevice(fmt.Sprintf("device-race-%d", idx), "USER-RACE"))
				}(i)
			}
			wg.Wait()

			successes, conflicts := 0, 0
			for _, err := range results {
				switch {
				case err == nil:
					successes++
				case errors.Is(err, ErrAlreadyExists):
					conflicts++
				}
			}
			assert.Equal(t, 1, successes)
			assert.Equal(t, 1, conflicts)
		})
	})
}

// --- Cleanup Tests ---

func TestMemoryStorage_CleanupExpired(t *testing.T) {
	t.Parallel()

	type cleanupTest struct {
		name       string
		setup      func(context.Context, *MemoryStorage)
		getStats   func(Stats) int
		verifyGone func(context.Context, *MemoryStorage) error
		verifyKeep func(context.Context, *MemoryStorage) error
	}

	client := testClient()
	tests := []cleanupTest{
		{
			name: "auth codes",
			setup: func(ctx context.Context, s *MemoryStorage) {
				_ = s.CreateAuthorizeCodeSession(ctx, "expired", newMockRequesterWithExpiration("exp", client, fosite.AuthorizeCode, time.Now().Add(-time.Hour)))
				_ = s.CreateAuthorizeCodeSession(ctx, "valid", newMockRequesterWithExpiration("val", client, fosite.AuthorizeCode, time.Now().Add(time.Hour)))
			},
			getStats: func(st Stats) int { return st.AuthCodes },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetAuthorizeCodeSession(ctx, "expired", nil)
				return err
			},
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetAuthorizeCodeSession(ctx, "valid", nil)
				return err
			},
		},
		{
			name: "access tokens",
			setup: func(ctx context.Context, s *MemoryStorage) {
				_ = s.CreateAccessTokenSession(ctx, "expired", newMockRequesterWithExpiration("exp", client, fosite.AccessToken, time.Now().Add(-time.Hour)))
				_ = s.CreateAccessTokenSession(ctx, "valid", newMockRequesterWithExpiration("val", client, fosite.AccessToken, time.Now().Add(time.Hour)))
			},
			getStats: func(st Stats) int { return st.AccessTokens },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetAccessTokenSession(ctx, "expired", nil)
				return err
			},
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetAccessTokenSession(ctx, "valid", nil)
				return err
			},
		},
		{
			name: "refresh tokens",
			setup: func(ctx context.Context, s *MemoryStorage) {
				_ = s.CreateRefreshTokenSession(ctx, "expired", "a", newMockRequesterWithExpiration("exp", client, fosite.RefreshToken, time.Now().Add(-time.Hour)))
				_ = s.CreateRefreshTokenSession(ctx, "valid", "a", newMockRequesterWithExpiration("val", client, fosite.RefreshToken, time.Now().Add(time.Hour)))
			},
			getStats: func(st Stats) int { return st.RefreshTokens },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetRefreshTokenSession(ctx, "expired", nil)
				return err
			},
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetRefreshTokenSession(ctx, "valid", nil)
				return err
			},
		},
		{
			name: "PKCE requests",
			setup: func(ctx context.Context, s *MemoryStorage) {
				_ = s.CreatePKCERequestSession(ctx, "expired", newMockRequesterWithExpiration("exp", client, fosite.AuthorizeCode, time.Now().Add(-time.Hour)))
				_ = s.CreatePKCERequestSession(ctx, "valid", newMockRequesterWithExpiration("val", client, fosite.AuthorizeCode, time.Now().Add(time.Hour)))
			},
			getStats: func(st Stats) int { return st.PKCERequests },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetPKCERequestSession(ctx, "expired", nil)
				return err
			},
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetPKCERequestSession(ctx, "valid", nil)
				return err
			},
		},
		{
			name: "upstream tokens",
			setup: func(ctx context.Context, s *MemoryStorage) {
				// Entry must be older than DefaultRefreshTokenTTL past access token expiry to be cleaned up
				_ = s.StoreUpstreamTokens(ctx, "expired", "provider-a", &UpstreamTokens{AccessToken: "exp", ExpiresAt: time.Now().Add(-DefaultRefreshTokenTTL - time.Hour)})
				_ = s.StoreUpstreamTokens(ctx, "valid", "provider-a", &UpstreamTokens{AccessToken: "val", ExpiresAt: time.Now().Add(time.Hour)})
			},
			getStats: func(st Stats) int { return st.UpstreamTokens },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetUpstreamTokens(ctx, "expired", "provider-a")
				return err
			},
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error {
				_, err := s.GetUpstreamTokens(ctx, "valid", "provider-a")
				return err
			},
		},
		{
			name: "client assertion JWTs",
			setup: func(_ context.Context, s *MemoryStorage) {
				// Add directly to avoid cleanup-on-set behavior
				s.mu.Lock()
				s.clientAssertionJWTs["expired"] = time.Now().Add(-time.Hour)
				s.clientAssertionJWTs["valid"] = time.Now().Add(time.Hour)
				s.mu.Unlock()
			},
			getStats:   func(st Stats) int { return st.ClientAssertionJWTs },
			verifyGone: func(ctx context.Context, s *MemoryStorage) error { return s.ClientAssertionJWTValid(ctx, "expired") }, // Should be valid (no error) when cleaned
			verifyKeep: func(ctx context.Context, s *MemoryStorage) error { return s.ClientAssertionJWTValid(ctx, "valid") },   // Should return ErrJTIKnown
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				tc.setup(ctx, s)
				assert.Equal(t, 2, tc.getStats(s.Stats()))

				s.cleanupExpired()

				assert.Equal(t, 1, tc.getStats(s.Stats()))
				if tc.name == "client assertion JWTs" {
					require.NoError(t, tc.verifyGone(ctx, s), "expired JTI should be valid (cleaned)")
					assert.ErrorIs(t, tc.verifyKeep(ctx, s), fosite.ErrJTIKnown, "valid JTI should still be known")
				} else {
					requireNotFoundError(t, tc.verifyGone(ctx, s))
					require.NoError(t, tc.verifyKeep(ctx, s))
				}
			})
		})
	}

	t.Run("upstream tokens with zero ExpiresAt are never evicted", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// Non-expiring token (ExpiresAt zero) must survive cleanup runs.
			_ = s.StoreUpstreamTokens(ctx, "never-expiring", "provider-a", &UpstreamTokens{
				AccessToken: "non-expiring-token",
				// ExpiresAt intentionally zero
			})
			// Expiring token to confirm cleanup still works.
			_ = s.StoreUpstreamTokens(ctx, "expired", "provider-a", &UpstreamTokens{
				AccessToken: "expired-token",
				ExpiresAt:   time.Now().Add(-DefaultRefreshTokenTTL - time.Hour),
			})

			assert.Equal(t, 2, s.Stats().UpstreamTokens)

			s.cleanupExpired()

			assert.Equal(t, 1, s.Stats().UpstreamTokens, "only the expiring token should be removed")

			tokens, err := s.GetUpstreamTokens(ctx, "never-expiring", "provider-a")
			require.NoError(t, err)
			require.NotNil(t, tokens)
			assert.Equal(t, "non-expiring-token", tokens.AccessToken)
			assert.True(t, tokens.ExpiresAt.IsZero())
		})
	})

	t.Run("non-expiring token with SessionExpiresAt is evicted after session bound passes", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.StoreUpstreamTokens(ctx, "sess-1", "github", &UpstreamTokens{
				AccessToken:      "pat-token",
				SessionExpiresAt: time.Now().Add(-DefaultRefreshTokenTTL - time.Second),
			})
			require.NoError(t, err)
			assert.Equal(t, 1, s.Stats().UpstreamTokens)

			s.cleanupExpired()

			assert.Equal(t, 0, s.Stats().UpstreamTokens)
			_, getErr := s.GetUpstreamTokens(ctx, "sess-1", "github")
			requireNotFoundError(t, getErr)
		})
	})

	t.Run("non-expiring token with future SessionExpiresAt is kept", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.StoreUpstreamTokens(ctx, "sess-2", "github", &UpstreamTokens{
				AccessToken:      "pat-token",
				SessionExpiresAt: time.Now().Add(time.Hour),
			})
			require.NoError(t, err)
			assert.Equal(t, 1, s.Stats().UpstreamTokens)

			s.cleanupExpired()

			assert.Equal(t, 1, s.Stats().UpstreamTokens)
		})
	})

	t.Run("cleanup expired invalidated codes", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			request := newMockRequesterWithExpiration("req-1", client, fosite.AuthorizeCode, time.Now().Add(time.Hour))
			require.NoError(t, s.CreateAuthorizeCodeSession(ctx, "code-1", request))
			require.NoError(t, s.InvalidateAuthorizeCodeSession(ctx, "code-1"))

			s.mu.Lock()
			if entry, ok := s.invalidatedCodes["code-1"]; ok {
				entry.expiresAt = time.Now().Add(-time.Hour)
			}
			s.mu.Unlock()

			assert.Equal(t, 1, s.Stats().InvalidatedCodes)
			s.cleanupExpired()
			assert.Equal(t, 0, s.Stats().InvalidatedCodes)
		})
	})
}

func TestMemoryStorage_CleanupLoop(t *testing.T) {
	t.Parallel()

	t.Run("cleanup runs periodically", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		storage := NewMemoryStorage(WithCleanupInterval(50 * time.Millisecond))
		defer storage.Close()

		client := testClient()
		expiredRequest := newMockRequesterWithExpiration("exp", client, fosite.AuthorizeCode, time.Now().Add(-time.Hour))
		require.NoError(t, storage.CreateAuthorizeCodeSession(ctx, "expired", expiredRequest))
		assert.Equal(t, 1, storage.Stats().AuthCodes)

		require.Eventually(t, func() bool {
			return storage.Stats().AuthCodes == 0
		}, 2*time.Second, 25*time.Millisecond, "expired auth code should be cleaned up")
	})

	t.Run("close stops cleanup goroutine", func(t *testing.T) {
		t.Parallel()
		storage := NewMemoryStorage(WithCleanupInterval(10 * time.Millisecond))

		done := make(chan struct{})
		go func() {
			storage.Close()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("Close did not return in time")
		}
	})
}

// --- Stats Test ---

func TestMemoryStorage_Stats(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		stats := s.Stats()
		assert.Equal(t, 0, stats.Clients)
		assert.Equal(t, 0, stats.AuthCodes)
		assert.Equal(t, 0, stats.AccessTokens)
		assert.Equal(t, 0, stats.RefreshTokens)
		assert.Equal(t, 0, stats.PKCERequests)
		assert.Equal(t, 0, stats.UpstreamTokens)
		assert.Equal(t, 0, stats.InvalidatedCodes)
		assert.Equal(t, 0, stats.ClientAssertionJWTs)
		assert.Equal(t, 0, stats.Users)
		assert.Equal(t, 0, stats.ProviderIdentities)

		client := testClient()
		_ = s.RegisterClient(ctx, client)
		request := newMockRequester("req-1", client)
		_ = s.CreateAuthorizeCodeSession(ctx, "code-1", request)
		_ = s.CreateAccessTokenSession(ctx, "access-1", request)
		_ = s.CreateRefreshTokenSession(ctx, "refresh-1", "access-1", request)
		_ = s.CreatePKCERequestSession(ctx, "pkce-1", request)
		_ = s.StoreUpstreamTokens(ctx, "upstream-1", "provider-a", &UpstreamTokens{AccessToken: "test"})
		_ = s.InvalidateAuthorizeCodeSession(ctx, "code-1")
		_ = s.SetClientAssertionJWT(ctx, "jti-1", time.Now().Add(time.Minute))

		now := time.Now()
		_ = s.CreateUser(ctx, &User{ID: "user-1", CreatedAt: now, UpdatedAt: now})
		_ = s.CreateProviderIdentity(ctx, &ProviderIdentity{
			UserID: "user-1", ProviderID: "google", ProviderSubject: "google-sub-1", LinkedAt: now,
		})

		stats = s.Stats()
		assert.Equal(t, 1, stats.Clients)
		assert.Equal(t, 1, stats.AuthCodes)
		assert.Equal(t, 1, stats.AccessTokens)
		assert.Equal(t, 1, stats.RefreshTokens)
		assert.Equal(t, 1, stats.PKCERequests)
		assert.Equal(t, 1, stats.UpstreamTokens)
		assert.Equal(t, 1, stats.InvalidatedCodes)
		assert.Equal(t, 1, stats.ClientAssertionJWTs)
		assert.Equal(t, 1, stats.Users)
		assert.Equal(t, 1, stats.ProviderIdentities)
	})
}

// --- Expiration Helper Test ---

func TestGetExpirationFromRequester(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		requester fosite.Requester
		tokenType fosite.TokenType
		expected  time.Duration // 0 means use default
	}{
		{"nil requester", nil, fosite.AccessToken, 0},
		{"nil session", &mockRequester{session: nil}, fosite.AccessToken, 0},
		{"zero expiration", &mockRequester{session: newMockSession()}, fosite.AccessToken, 0},
	}

	defaultTTL := time.Hour
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := time.Now()
			exp := getExpirationFromRequester(tt.requester, tt.tokenType, defaultTTL)
			after := time.Now()
			assert.True(t, exp.After(before.Add(defaultTTL-time.Second)))
			assert.True(t, exp.Before(after.Add(defaultTTL+time.Second)))
		})
	}

	t.Run("valid expiration is returned", func(t *testing.T) {
		t.Parallel()
		expectedExp := time.Now().Add(2 * time.Hour)
		session := newMockSession()
		session.SetExpiresAt(fosite.AccessToken, expectedExp)
		exp := getExpirationFromRequester(&mockRequester{session: session}, fosite.AccessToken, time.Hour)
		assert.WithinDuration(t, expectedExp, exp, time.Second)
	})
}

// --- Input Validation Tests ---

func TestMemoryStorage_InputValidation(t *testing.T) {
	t.Parallel()

	client := testClient()
	tests := []struct {
		name    string
		fn      func(context.Context, *MemoryStorage) error
		wantErr error
	}{
		{"CreateAuthorizeCodeSession empty code", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateAuthorizeCodeSession(ctx, "", newMockRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateAuthorizeCodeSession nil request", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateAuthorizeCodeSession(ctx, "code", nil)
		}, fosite.ErrInvalidRequest},
		{"CreateAccessTokenSession empty signature", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateAccessTokenSession(ctx, "", newMockRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateAccessTokenSession nil request", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateAccessTokenSession(ctx, "sig", nil)
		}, fosite.ErrInvalidRequest},
		{"CreateRefreshTokenSession empty signature", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateRefreshTokenSession(ctx, "", "a", newMockRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreateRefreshTokenSession nil request", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateRefreshTokenSession(ctx, "sig", "a", nil)
		}, fosite.ErrInvalidRequest},
		{"CreatePKCERequestSession empty signature", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreatePKCERequestSession(ctx, "", newMockRequester("r", client))
		}, fosite.ErrInvalidRequest},
		{"CreatePKCERequestSession nil request", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreatePKCERequestSession(ctx, "sig", nil)
		}, fosite.ErrInvalidRequest},
		{"StoreUpstreamTokens empty sessionID", func(ctx context.Context, s *MemoryStorage) error {
			return s.StoreUpstreamTokens(ctx, "", "provider-a", &UpstreamTokens{AccessToken: "t"})
		}, fosite.ErrInvalidRequest},
		{"StorePendingAuthorization empty state", func(ctx context.Context, s *MemoryStorage) error {
			return s.StorePendingAuthorization(ctx, "", &PendingAuthorization{ClientID: "c"})
		}, fosite.ErrInvalidRequest},
		{"StorePendingAuthorization nil pending", func(ctx context.Context, s *MemoryStorage) error {
			return s.StorePendingAuthorization(ctx, "state", nil)
		}, fosite.ErrInvalidRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				err := tt.fn(ctx, s)
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
			})
		})
	}

	t.Run("StoreUpstreamTokens nil tokens is valid", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.StoreUpstreamTokens(ctx, "session-id", "provider-a", nil))
			retrieved, err := s.GetUpstreamTokens(ctx, "session-id", "provider-a")
			require.NoError(t, err)
			assert.Nil(t, retrieved)
		})
	})
}

// --- User Storage Tests ---

func TestMemoryStorage_User(t *testing.T) {
	t.Parallel()

	makeUser := func(id string) *User {
		now := time.Now()
		return &User{ID: id, CreatedAt: now, UpdatedAt: now}
	}

	t.Run("create and get", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			user := makeUser("user-123")
			require.NoError(t, s.CreateUser(ctx, user))

			retrieved, err := s.GetUser(ctx, "user-123")
			require.NoError(t, err)
			assert.Equal(t, user.ID, retrieved.ID)
			assert.Equal(t, user.CreatedAt.Unix(), retrieved.CreatedAt.Unix())
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetUser(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create duplicate", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			user := makeUser("user-123")
			require.NoError(t, s.CreateUser(ctx, user))
			err := s.CreateUser(ctx, user)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("delete", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			require.NoError(t, s.CreateUser(ctx, makeUser("to-delete")))
			require.NoError(t, s.DeleteUser(ctx, "to-delete"))
			_, err := s.GetUser(ctx, "to-delete")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("delete non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.DeleteUser(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})
}

func TestMemoryStorage_ProviderIdentity(t *testing.T) {
	t.Parallel()

	makeIdentity := func(providerID, providerSubject, userID string) *ProviderIdentity {
		now := time.Now()
		return &ProviderIdentity{
			UserID:          userID,
			ProviderID:      providerID,
			ProviderSubject: providerSubject,
			LinkedAt:        now,
			LastUsedAt:      now,
		}
	}

	t.Run("create and get", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// First create the user
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-123", CreatedAt: now, UpdatedAt: now}))

			identity := makeIdentity("google", "google-sub-123", "user-123")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			retrieved, err := s.GetProviderIdentity(ctx, "google", "google-sub-123")
			require.NoError(t, err)
			assert.Equal(t, identity.UserID, retrieved.UserID)
			assert.Equal(t, identity.ProviderID, retrieved.ProviderID)
			assert.Equal(t, identity.ProviderSubject, retrieved.ProviderSubject)
		})
	})

	t.Run("get non-existent", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetProviderIdentity(ctx, "github", "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create for non-existent user", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			identity := makeIdentity("google", "google-sub-123", "non-existent-user")
			err := s.CreateProviderIdentity(ctx, identity)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("create duplicate", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// First create the user
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-123", CreatedAt: now, UpdatedAt: now}))

			identity := makeIdentity("google", "google-sub-123", "user-123")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))
			err := s.CreateProviderIdentity(ctx, identity)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrAlreadyExists)
		})
	})

	t.Run("update last used at", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			// Create user and identity
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-update", CreatedAt: now, UpdatedAt: now}))
			identity := makeIdentity("google", "google-sub-update", "user-update")
			require.NoError(t, s.CreateProviderIdentity(ctx, identity))

			// Update last used at
			newLastUsed := now.Add(time.Hour)
			require.NoError(t, s.UpdateProviderIdentityLastUsed(ctx, "google", "google-sub-update", newLastUsed))

			// Verify the update
			retrieved, err := s.GetProviderIdentity(ctx, "google", "google-sub-update")
			require.NoError(t, err)
			assert.WithinDuration(t, newLastUsed, retrieved.LastUsedAt, time.Second)
		})
	})

	t.Run("update last used at for non-existent identity", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			err := s.UpdateProviderIdentityLastUsed(ctx, "github", "non-existent", time.Now())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})
}

func TestMemoryStorage_GetUserProviderIdentities(t *testing.T) {
	t.Parallel()

	t.Run("returns all identities for user", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-1", CreatedAt: now, UpdatedAt: now}))

			// Create multiple identities for the user
			id1 := &ProviderIdentity{UserID: "user-1", ProviderID: "google", ProviderSubject: "google-sub", LinkedAt: now}
			id2 := &ProviderIdentity{UserID: "user-1", ProviderID: "github", ProviderSubject: "github-sub", LinkedAt: now}
			require.NoError(t, s.CreateProviderIdentity(ctx, id1))
			require.NoError(t, s.CreateProviderIdentity(ctx, id2))

			identities, err := s.GetUserProviderIdentities(ctx, "user-1")
			require.NoError(t, err)
			assert.Len(t, identities, 2)

			// Verify both providers are present
			providers := make(map[string]bool)
			for _, id := range identities {
				providers[id.ProviderID] = true
				assert.Equal(t, "user-1", id.UserID)
			}
			assert.True(t, providers["google"])
			assert.True(t, providers["github"])
		})
	})

	t.Run("returns empty slice for user with no identities", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "lonely-user", CreatedAt: now, UpdatedAt: now}))

			identities, err := s.GetUserProviderIdentities(ctx, "lonely-user")
			require.NoError(t, err)
			assert.Empty(t, identities)
		})
	})

	t.Run("returns error for non-existent user", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			_, err := s.GetUserProviderIdentities(ctx, "non-existent")
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrNotFound)
		})
	})

	t.Run("does not return other users identities", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-a", CreatedAt: now, UpdatedAt: now}))
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-b", CreatedAt: now, UpdatedAt: now}))

			// Create identities for both users
			require.NoError(t, s.CreateProviderIdentity(ctx, &ProviderIdentity{
				UserID: "user-a", ProviderID: "google", ProviderSubject: "sub-a", LinkedAt: now,
			}))
			require.NoError(t, s.CreateProviderIdentity(ctx, &ProviderIdentity{
				UserID: "user-b", ProviderID: "google", ProviderSubject: "sub-b", LinkedAt: now,
			}))

			// Get only user-a's identities
			identities, err := s.GetUserProviderIdentities(ctx, "user-a")
			require.NoError(t, err)
			assert.Len(t, identities, 1)
			assert.Equal(t, "sub-a", identities[0].ProviderSubject)
		})
	})

	t.Run("returns defensive copies", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			now := time.Now()
			require.NoError(t, s.CreateUser(ctx, &User{ID: "user-copy", CreatedAt: now, UpdatedAt: now}))
			require.NoError(t, s.CreateProviderIdentity(ctx, &ProviderIdentity{
				UserID: "user-copy", ProviderID: "google", ProviderSubject: "sub-copy", LinkedAt: now,
			}))

			identities, err := s.GetUserProviderIdentities(ctx, "user-copy")
			require.NoError(t, err)
			require.Len(t, identities, 1)

			// Modify the returned identity
			identities[0].ProviderSubject = "modified"

			// Fetch again and verify original is unchanged
			identities2, err := s.GetUserProviderIdentities(ctx, "user-copy")
			require.NoError(t, err)
			assert.Equal(t, "sub-copy", identities2[0].ProviderSubject)
		})
	})
}

func TestMemoryStorage_DeleteUser_CascadesAssociatedData(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		now := time.Now()
		user := &User{ID: "user-cascade", CreatedAt: now, UpdatedAt: now}
		require.NoError(t, s.CreateUser(ctx, user))

		// Create another user for comparison
		otherUser := &User{ID: "other-user", CreatedAt: now, UpdatedAt: now}
		require.NoError(t, s.CreateUser(ctx, otherUser))

		// Link multiple provider identities to the user
		identity1 := &ProviderIdentity{UserID: "user-cascade", ProviderID: "google", ProviderSubject: "google-sub", LinkedAt: now}
		identity2 := &ProviderIdentity{UserID: "user-cascade", ProviderID: "github", ProviderSubject: "github-sub", LinkedAt: now}
		require.NoError(t, s.CreateProviderIdentity(ctx, identity1))
		require.NoError(t, s.CreateProviderIdentity(ctx, identity2))

		// Also create an identity for a different user to ensure it is not deleted
		otherIdentity := &ProviderIdentity{UserID: "other-user", ProviderID: "google", ProviderSubject: "other-google-sub", LinkedAt: now}
		require.NoError(t, s.CreateProviderIdentity(ctx, otherIdentity))

		// Store upstream tokens for both users
		userTokens := &UpstreamTokens{
			ProviderID: "google", AccessToken: "user-token", UserID: "user-cascade",
			UpstreamSubject: "google-sub", ClientID: "client-1",
		}
		otherTokens := &UpstreamTokens{
			ProviderID: "google", AccessToken: "other-token", UserID: "other-user",
			UpstreamSubject: "other-google-sub", ClientID: "client-1",
		}
		require.NoError(t, s.StoreUpstreamTokens(ctx, "session-user", "google", userTokens))
		require.NoError(t, s.StoreUpstreamTokens(ctx, "session-other", "google", otherTokens))

		assert.Equal(t, 2, s.Stats().Users)
		assert.Equal(t, 3, s.Stats().ProviderIdentities)
		assert.Equal(t, 2, s.Stats().UpstreamTokens)

		require.NoError(t, s.DeleteUser(ctx, "user-cascade"))

		assert.Equal(t, 1, s.Stats().Users) // other-user still exists
		assert.Equal(t, 1, s.Stats().ProviderIdentities)
		assert.Equal(t, 1, s.Stats().UpstreamTokens)

		// Verify the user's identities are gone
		_, err := s.GetProviderIdentity(ctx, "google", "google-sub")
		assert.ErrorIs(t, err, ErrNotFound)
		_, err = s.GetProviderIdentity(ctx, "github", "github-sub")
		assert.ErrorIs(t, err, ErrNotFound)

		// Verify the user's upstream tokens are gone
		_, err = s.GetUpstreamTokens(ctx, "session-user", "google")
		assert.ErrorIs(t, err, ErrNotFound)

		// Verify the other user's identity is still there
		retrieved, err := s.GetProviderIdentity(ctx, "google", "other-google-sub")
		require.NoError(t, err)
		assert.Equal(t, "other-user", retrieved.UserID)

		// Verify the other user's upstream tokens are still there
		otherRetrieved, err := s.GetUpstreamTokens(ctx, "session-other", "google")
		require.NoError(t, err)
		assert.Equal(t, "other-token", otherRetrieved.AccessToken)
	})
}

func TestMemoryStorage_UserInputValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fn      func(context.Context, *MemoryStorage) error
		wantErr error
	}{
		{"CreateUser nil user", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateUser(ctx, nil)
		}, fosite.ErrInvalidRequest},
		{"CreateUser empty ID", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateUser(ctx, &User{ID: ""})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity nil identity", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateProviderIdentity(ctx, nil)
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty user ID", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "", ProviderID: "google", ProviderSubject: "sub"})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty provider ID", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "user-1", ProviderID: "", ProviderSubject: "sub"})
		}, fosite.ErrInvalidRequest},
		{"CreateProviderIdentity empty provider subject", func(ctx context.Context, s *MemoryStorage) error {
			return s.CreateProviderIdentity(ctx, &ProviderIdentity{UserID: "user-1", ProviderID: "google", ProviderSubject: ""})
		}, fosite.ErrInvalidRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				err := tt.fn(ctx, s)
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
			})
		})
	}
}

// --- Concurrent Access Tests ---

func TestMemoryStorage_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	t.Run("concurrent writes", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			client := testClient()
			var wg sync.WaitGroup
			for i := 0; i < 100; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					_ = s.CreateAuthorizeCodeSession(ctx, fmt.Sprintf("code-%d", idx), newMockRequester(fmt.Sprintf("req-%d", idx), client))
				}(i)
			}
			wg.Wait()
		})
	})

	t.Run("concurrent reads and writes", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			client := testClient()
			for i := 0; i < 10; i++ {
				_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("preload-%d", i), newMockRequester("preload", client))
			}

			var wg sync.WaitGroup
			for i := 0; i < 100; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("token-%d", idx), newMockRequester(fmt.Sprintf("req-%d", idx), client))
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetAccessTokenSession(ctx, fmt.Sprintf("preload-%d", idx%10), nil)
				}(i)
			}
			wg.Wait()
		})
	})

	t.Run("concurrent client registration and lookup", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			var wg sync.WaitGroup
			numGoroutines := 50
			for i := 0; i < numGoroutines; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					_ = s.RegisterClient(ctx, &mockClient{id: fmt.Sprintf("client-%d", idx)})
				}(i)
				go func(idx int) {
					defer wg.Done()
					_, _ = s.GetClient(ctx, fmt.Sprintf("client-%d", idx))
				}(i)
			}
			wg.Wait()

			for i := 0; i < numGoroutines; i++ {
				client, err := s.GetClient(ctx, fmt.Sprintf("client-%d", i))
				require.NoError(t, err, "client-%d should exist", i)
				assert.Equal(t, fmt.Sprintf("client-%d", i), client.GetID())
			}
		})
	})

	t.Run("concurrent cleanup with writes", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			client := testClient()
			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(2)
				go func(idx int) {
					defer wg.Done()
					_ = s.CreateAccessTokenSession(ctx, fmt.Sprintf("token-%d", idx), newMockRequester(fmt.Sprintf("req-%d", idx), client))
				}(i)
				go func(_ int) {
					defer wg.Done()
					s.cleanupExpired()
				}(i)
			}
			wg.Wait()
		})
	})
}

func TestMemoryStorage_DCRCredentials_RoundTrip(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://thv.example.com",
			UpstreamID:  "https://idp.example.com",
			RedirectURI: "https://thv.example.com/oauth/callback",
			ScopesHash:  ScopesHash([]string{"openid", "profile"}),
		}
		creds := &DCRCredentials{
			Key:                     key,
			ProviderName:            "atlassian",
			ClientID:                "client-abc",
			ClientSecret:            "secret-xyz",
			TokenEndpointAuthMethod: "client_secret_basic",
			RegistrationAccessToken: "rat-123",
			RegistrationClientURI:   "https://idp.example.com/register/client-abc",
			AuthorizationEndpoint:   "https://idp.example.com/authorize",
			TokenEndpoint:           "https://idp.example.com/token",
			CreatedAt:               time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC),
			ClientSecretExpiresAt:   time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC),
		}

		authoritative, err := s.StoreDCRCredentialsIfAbsent(ctx, creds)
		require.NoError(t, err)
		assert.Equal(t, *creds, *authoritative)

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		require.NotNil(t, got)

		// Every field round-trips, including the embedded Key.
		assert.Equal(t, *creds, *got)
	})
}

func TestMemoryStorage_DCRCredentials_DistinctKeysDoNotCollide(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		mkKey := func(issuer, upstreamID, redirect string, scopes []string) DCRKey {
			return DCRKey{
				Issuer:      issuer,
				UpstreamID:  upstreamID,
				RedirectURI: redirect,
				ScopesHash:  ScopesHash(scopes),
			}
		}
		mkCreds := func(key DCRKey, clientID string) *DCRCredentials {
			return &DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}
		entries := []*DCRCredentials{
			mkCreds(mkKey("https://idp-a.example.com", "https://up-a", "https://x/cb", []string{"openid"}), "a"),
			mkCreds(mkKey("https://idp-b.example.com", "https://up-a", "https://x/cb", []string{"openid"}), "b"),
			mkCreds(mkKey("https://idp-a.example.com", "https://up-a", "https://y/cb", []string{"openid"}), "c"),
			mkCreds(mkKey("https://idp-a.example.com", "https://up-a", "https://x/cb", []string{"openid", "email"}), "d"),
			// Differs from entry "a" only by UpstreamID — two OAuth2 upstreams
			// inside one embedded authserver sharing issuer, redirect, and
			// scopes. Before UpstreamID joined the key these collided (#5823).
			mkCreds(mkKey("https://idp-a.example.com", "https://up-b", "https://x/cb", []string{"openid"}), "e"),
			// Differs from entry "a" only by the operator-set RotationKey: a
			// rotation addresses its own entry and leaves "a" reachable.
			func() *DCRCredentials {
				key := mkKey("https://idp-a.example.com", "https://up-a", "https://x/cb", []string{"openid"})
				key.RotationKey = "r2"
				return mkCreds(key, "f")
			}(),
		}
		for _, e := range entries {
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, e)
			require.NoError(t, err)
		}

		for _, want := range entries {
			got, err := s.GetDCRCredentials(ctx, want.Key)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, want.ClientID, got.ClientID)
		}
	})
}

// TestMemoryStorage_DCRCredentials_FirstClaimWins pins the create-if-absent
// contract that replaced unconditional overwrite: a second
// StoreDCRCredentialsIfAbsent for a key that already holds a (non-expired)
// value must not replace it. It returns the existing entry as the
// authoritative value instead, mirroring RedisStorage's create-if-absent
// claim so the two backends behave symmetrically for a concurrent-
// registration race.
func TestMemoryStorage_DCRCredentials_FirstClaimWins(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://idp.example.com",
			UpstreamID:  "https://upstream.example.com",
			RedirectURI: "https://x/cb",
			ScopesHash:  ScopesHash([]string{"openid"}),
		}
		mkCreds := func(clientID string) *DCRCredentials {
			return &DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}

		first, err := s.StoreDCRCredentialsIfAbsent(ctx, mkCreds("first"))
		require.NoError(t, err)
		assert.Equal(t, "first", first.ClientID)

		second, err := s.StoreDCRCredentialsIfAbsent(ctx, mkCreds("second"))
		require.NoError(t, err)
		assert.Equal(t, "first", second.ClientID,
			"the loser must get back the winner's credentials, not its own")

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "first", got.ClientID, "the store must keep the first-claimed entry")
	})
}

// TestMemoryStorage_DCRCredentials_ExpiredEntryCanBeReclaimed pins the
// TTL-awareness of the in-memory "absent" check: the in-memory backend has
// no native TTL, so an existing entry whose ClientSecretExpiresAt is already
// in the past must be treated as absent — otherwise an expired secret would
// permanently block re-registration, unlike the Redis backend where the row
// self-evicts.
func TestMemoryStorage_DCRCredentials_ExpiredEntryCanBeReclaimed(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://idp.example.com",
			UpstreamID:  "https://upstream.example.com",
			RedirectURI: "https://x/cb",
			ScopesHash:  ScopesHash([]string{"openid"}),
		}
		expired, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "expired-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: time.Now().Add(-time.Hour),
		})
		require.NoError(t, err)
		assert.Equal(t, "expired-client", expired.ClientID)

		reclaimed, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "fresh-client",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)
		assert.Equal(t, "fresh-client", reclaimed.ClientID,
			"an expired entry must be treated as absent and reclaimable")

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "fresh-client", got.ClientID)
	})
}

func TestMemoryStorage_DCRCredentials_NotFound(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		_, err := s.GetDCRCredentials(ctx, DCRKey{Issuer: "https://unknown.example.com"})
		requireNotFoundError(t, err)
	})
}

// TestMemoryStorage_DCRCredentials_UpdateReplacesExisting pins the core
// UpdateDCRCredentialsIfPresent contract: an existing row is rewritten in
// place with the incoming creds, the returned value reflects the rewrite, and
// a subsequent Get observes the new fields. This is the write path
// StoreDCRCredentialsIfAbsent cannot provide (it silently no-ops on an
// existing key).
func TestMemoryStorage_DCRCredentials_UpdateReplacesExisting(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-original",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		updated := &DCRCredentials{
			Key:                     key,
			ClientID:                "client-original",
			ClientSecret:            "secret-rotated",
			TokenEndpointAuthMethod: "client_secret_basic",
			AuthorizationEndpoint:   "https://idp.example.com/auth",
			TokenEndpoint:           "https://idp.example.com/token",
		}
		got, err := s.UpdateDCRCredentialsIfPresent(ctx, updated)
		require.NoError(t, err)
		assert.Equal(t, *updated, *got, "the returned value must reflect the rewrite")

		reread, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", reread.ClientSecret, "the stored row must reflect the rewrite")
		assert.Equal(t, "client_secret_basic", reread.TokenEndpointAuthMethod)
	})
}

// TestMemoryStorage_DCRCredentials_UpdateAbsentReturnsNotFound pins the
// never-create contract: updating a key with no existing row returns a wrapped
// ErrNotFound and writes nothing, so an update racing a delete or a
// not-yet-created record fails loudly rather than silently creating.
func TestMemoryStorage_DCRCredentials_UpdateAbsentReturnsNotFound(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := dcrFixtureKey()
		_, err := s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		requireNotFoundError(t, err)

		// Nothing was created.
		_, getErr := s.GetDCRCredentials(ctx, key)
		requireNotFoundError(t, getErr)
	})
}

// TestMemoryStorage_DCRCredentials_UpdateExpiredPresentRow pins the deliberate
// asymmetry with StoreDCRCredentialsIfAbsent: presence is physical, not
// liveness. An expired-but-present row is updatable (unlike Store, which
// treats an expired row as absent), so the Get→transform→Update round-trip a
// storage decorator performs works even on a row whose ClientSecretExpiresAt
// has already passed.
func TestMemoryStorage_DCRCredentials_UpdateExpiredPresentRow(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: time.Now().Add(-time.Hour),
		})
		require.NoError(t, err)

		got, err := s.UpdateDCRCredentialsIfPresent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-rotated",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			ClientSecretExpiresAt: time.Now().Add(-time.Hour),
		})
		require.NoError(t, err, "an expired-but-present row must be updatable")
		assert.Equal(t, "secret-rotated", got.ClientSecret)

		reread, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", reread.ClientSecret)
	})
}

// TestMemoryStorage_DCRCredentials_UpdateInvalidInputRejected pins that Update
// runs the same validateDCRCredentialsForStore gate as Store. The full
// per-field matrix is covered by
// TestMemoryStorage_DCRCredentials_StoreInvalidInputRejected against the shared
// function; this only confirms Update is wired to it.
func TestMemoryStorage_DCRCredentials_UpdateInvalidInputRejected(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		_, err := s.UpdateDCRCredentialsIfPresent(ctx, nil)
		require.Error(t, err)
		assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
	})
}

// TestMemoryStorage_DCRCredentials_UpdateCopyIsolatesCaller pins the
// defensive-copy-on-input contract: mutating the creds after a successful
// Update must not reach the persisted row.
func TestMemoryStorage_DCRCredentials_UpdateCopyIsolatesCaller(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-original",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		input := &DCRCredentials{
			Key:                   key,
			ClientID:              "client-abc",
			ClientSecret:          "secret-rotated",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
		_, err = s.UpdateDCRCredentialsIfPresent(ctx, input)
		require.NoError(t, err)

		input.ClientSecret = "mutated-after-update"
		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "secret-rotated", got.ClientSecret,
			"caller mutation after Update must not reach persisted state")
	})
}

// TestMemoryStorage_DCRCredentials_UpdateIfUnchanged pins the
// UpdateDCRCredentialsIfUnchanged compare-and-set contract: a row that still
// equals expected is overwritten, a row that changed after expected was read
// is refused with ErrDCRCredentialsChanged, and an absent row is refused with
// ErrNotFound — in both refusal cases nothing is written.
func TestMemoryStorage_DCRCredentials_UpdateIfUnchanged(t *testing.T) {
	t.Parallel()

	t.Run("unchanged row is overwritten", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
			require.NoError(t, err)
			expected, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			replacement := dcrCASFixture(key, "replacement")
			got, err := s.UpdateDCRCredentialsIfUnchanged(ctx, replacement, expected)
			require.NoError(t, err)
			assert.Equal(t, *replacement, *got)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *replacement, *reread)
		})
	})

	t.Run("changed row is refused and left intact", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			key := dcrFixtureKey()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
			require.NoError(t, err)
			stale, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)

			// A concurrent writer replaces the row after the stale read.
			newer := dcrCASFixture(key, "newer")
			_, err = s.UpdateDCRCredentialsIfPresent(ctx, newer)
			require.NoError(t, err)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "stale-writer"), stale)
			require.ErrorIs(t, err, ErrDCRCredentialsChanged)

			reread, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *newer, *reread, "a refused compare-and-set must not write")
		})
	})

	t.Run("absent row returns not-found and does not create", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			key := dcrFixtureKey()
			_, err := s.UpdateDCRCredentialsIfUnchanged(ctx,
				dcrCASFixture(key, "replacement"), dcrCASFixture(key, "original"))
			requireNotFoundError(t, err)

			_, getErr := s.GetDCRCredentials(ctx, key)
			requireNotFoundError(t, getErr)
		})
	})

	t.Run("equal instants in different locations compare equal", func(t *testing.T) {
		withStorage(t, func(ctx context.Context, s *MemoryStorage) {
			key := dcrFixtureKey()
			stored := dcrCASFixture(key, "original")
			stored.CreatedAt = time.Now()
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, stored)
			require.NoError(t, err)

			expected := dcrCASFixture(key, "original")
			expected.CreatedAt = stored.CreatedAt.In(time.FixedZone("elsewhere", 3600))
			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, dcrCASFixture(key, "replacement"), expected)
			require.NoError(t, err)
		})
	})
}

// TestMemoryStorage_DCRCredentials_UpdateIfUnchangedPerField runs the shared
// per-field comparison test against the memory backend.
func TestMemoryStorage_DCRCredentials_UpdateIfUnchangedPerField(t *testing.T) {
	t.Parallel()
	runDCRCASPerFieldTest(t, func(t *testing.T) DCRCredentialStore {
		t.Helper()
		s := NewMemoryStorage()
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

// TestDCRCredentialsEqual_TimeFieldsCompareByInstant pins that
// dcrCredentialsEqual compares every time.Time field of DCRCredentials by
// instant, not with ==. It discovers the fields by reflection, so a time
// field added to DCRCredentials without a matching Equal in the helper fails
// here instead of silently reintroducing monotonic-clock/location mismatches.
func TestDCRCredentialsEqual_TimeFieldsCompareByInstant(t *testing.T) {
	t.Parallel()

	timeType := reflect.TypeFor[time.Time]()
	typ := reflect.TypeFor[DCRCredentials]()
	elsewhere := time.FixedZone("elsewhere", 3600)

	for i := range typ.NumField() {
		field := typ.Field(i)
		if field.Type != timeType {
			continue
		}
		t.Run(field.Name, func(t *testing.T) {
			t.Parallel()
			now := time.Now() // carries a monotonic reading
			a := dcrCASFixture(dcrFixtureKey(), "original")
			b := cloneDCRCredentials(a)
			reflect.ValueOf(a).Elem().Field(i).Set(reflect.ValueOf(now))
			reflect.ValueOf(b).Elem().Field(i).Set(reflect.ValueOf(now.Round(0).In(elsewhere)))

			assert.True(t, dcrCredentialsEqual(a, b),
				"equal instants in %s must compare equal regardless of monotonic reading or location", field.Name)

			reflect.ValueOf(b).Elem().Field(i).Set(reflect.ValueOf(now.Add(time.Nanosecond)))
			assert.False(t, dcrCredentialsEqual(a, b), "different instants in %s must not compare equal", field.Name)
		})
	}
}

// TestMemoryStorage_DCRCredentials_UpdateIfUnchangedInvalidInput pins the
// input contract: creds runs the shared validateDCRCredentialsForStore gate,
// expected must be non-nil, and expected must address the same key as creds.
func TestMemoryStorage_DCRCredentials_UpdateIfUnchangedInvalidInput(t *testing.T) {
	t.Parallel()

	key := dcrFixtureKey()
	otherKey := key
	otherKey.UpstreamID = "other-upstream"

	tests := []struct {
		name     string
		creds    *DCRCredentials
		expected *DCRCredentials
	}{
		{name: "nil creds", creds: nil, expected: dcrCASFixture(key, "original")},
		{name: "nil expected", creds: dcrCASFixture(key, "replacement"), expected: nil},
		{name: "mismatched key", creds: dcrCASFixture(key, "replacement"), expected: dcrCASFixture(otherKey, "original")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				_, err := s.UpdateDCRCredentialsIfUnchanged(ctx, tt.creds, tt.expected)
				require.Error(t, err)
				assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
			})
		})
	}
}

// TestMemoryStorage_DCRCredentials_UpdateIfUnchangedConcurrent pins that the
// compare and the write are atomic: of N writers that all read the same row
// and race to replace it, exactly one wins and the rest are refused.
func TestMemoryStorage_DCRCredentials_UpdateIfUnchangedConcurrent(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		const goroutines = 8
		key := dcrFixtureKey()
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, dcrCASFixture(key, "original"))
		require.NoError(t, err)
		expected, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)

		start := make(chan struct{})
		errs := make([]error, goroutines)
		var wg sync.WaitGroup
		for g := range goroutines {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[g] = s.UpdateDCRCredentialsIfUnchanged(ctx,
					dcrCASFixture(key, fmt.Sprintf("secret-%d", g)), expected)
			}()
		}
		close(start)
		wg.Wait()

		requireSingleDCRCASWinner(t, errs)
	})
}

// TestMemoryStorage_DCRCredentials_StoreInvalidInputRejected pins the
// fail-loud-on-invalid-input contract: nil creds, an unpopulated Key
// (empty Issuer, UpstreamID, RedirectURI, or ScopesHash), and missing RFC 7591
// mandatory response fields (ClientID, AuthorizationEndpoint,
// TokenEndpoint) must be rejected with fosite.ErrInvalidRequest rather
// than producing a working-looking write that fails downstream at the
// upstream's token endpoint.
func TestMemoryStorage_DCRCredentials_StoreInvalidInputRejected(t *testing.T) {
	t.Parallel()

	// validCreds returns a fully-populated DCRCredentials that subtests
	// mutate to isolate a single missing field. Keeping every other field
	// valid ensures the assertion proves which field was rejected.
	validCreds := func() *DCRCredentials {
		return &DCRCredentials{
			Key: DCRKey{
				Issuer:      "https://idp.example.com",
				UpstreamID:  "https://upstream.example.com",
				RedirectURI: "https://x/cb",
				ScopesHash:  ScopesHash([]string{"openid"}),
			},
			ClientID:              "abc",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
	}

	tests := []struct {
		name    string
		mutator func(*DCRCredentials) *DCRCredentials
	}{
		{
			name:    "nil creds",
			mutator: func(*DCRCredentials) *DCRCredentials { return nil },
		},
		{
			name: "empty issuer",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.Issuer = ""
				return c
			},
		},
		{
			name: "empty upstream_id",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.UpstreamID = ""
				return c
			},
		},
		{
			name: "empty redirect_uri",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.RedirectURI = ""
				return c
			},
		},
		{
			name: "empty scopes_hash",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.Key.ScopesHash = ""
				return c
			},
		},
		{
			name: "empty client_id",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.ClientID = ""
				return c
			},
		},
		{
			name: "empty authorization_endpoint",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.AuthorizationEndpoint = ""
				return c
			},
		},
		{
			name: "empty token_endpoint",
			mutator: func(c *DCRCredentials) *DCRCredentials {
				c.TokenEndpoint = ""
				return c
			},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			withStorage(t, func(ctx context.Context, s *MemoryStorage) {
				_, err := s.StoreDCRCredentialsIfAbsent(ctx, tc.mutator(validCreds()))
				require.Error(t, err)
				assert.ErrorIs(t, err, fosite.ErrInvalidRequest)
				// Confirm the rejection did not partially populate the store.
				assert.Equal(t, 0, s.Stats().DCRCredentials,
					"rejected Store must not leave any entry behind")
			})
		})
	}
}

// TestMemoryStorage_DCRCredentials_GetReturnsDefensiveCopy pins the
// defensive-copy contract: a caller mutating the returned record must not
// affect persisted state.
func TestMemoryStorage_DCRCredentials_GetReturnsDefensiveCopy(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://idp.example.com",
			UpstreamID:  "https://upstream.example.com",
			RedirectURI: "https://x/cb",
			ScopesHash:  ScopesHash([]string{"openid"}),
		}
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "orig",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		})
		require.NoError(t, err)

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		got.ClientID = "tampered-by-caller"

		refetched, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "orig", refetched.ClientID)
	})
}

// TestMemoryStorage_DCRCredentials_StoreCopyIsolatesCaller pins the
// store-side defensive-copy contract: a caller mutating the input *after*
// Store must not affect persisted state.
func TestMemoryStorage_DCRCredentials_StoreCopyIsolatesCaller(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://idp.example.com",
			UpstreamID:  "https://upstream.example.com",
			RedirectURI: "https://x/cb",
			ScopesHash:  ScopesHash([]string{"openid"}),
		}
		input := &DCRCredentials{
			Key:                   key,
			ClientID:              "orig",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
		}
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, input)
		require.NoError(t, err)

		input.ClientID = "tampered-after-store"

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "orig", got.ClientID)
	})
}

// TestMemoryStorage_DCRCredentials_ExcludedFromCleanupExpired pins the
// invariant that DCR entries are NOT swept by cleanupExpired. The Redis
// backend applies TTL via SetEX; the in-memory backend keeps entries for the
// process lifetime.
func TestMemoryStorage_DCRCredentials_ExcludedFromCleanupExpired(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		key := DCRKey{
			Issuer:      "https://idp.example.com",
			UpstreamID:  "https://upstream.example.com",
			RedirectURI: "https://x/cb",
			ScopesHash:  ScopesHash([]string{"openid"}),
		}
		_, err := s.StoreDCRCredentialsIfAbsent(ctx, &DCRCredentials{
			Key:                   key,
			ClientID:              "abc",
			AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint:         "https://idp.example.com/token",
			CreatedAt:             time.Now().Add(-365 * 24 * time.Hour),
		})
		require.NoError(t, err)

		s.cleanupExpired()

		got, err := s.GetDCRCredentials(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, "abc", got.ClientID)
	})
}

// TestMemoryStorage_DCRCredentials_ConcurrentAccess fans out N goroutines
// performing alternating StoreDCRCredentialsIfAbsent / GetDCRCredentials against
// overlapping and disjoint keys, exercising the sync.RWMutex guard
// advertised in the DCRCredentialStore contract. With go test -race this
// catches a future change that drops the lock or returns an internal
// pointer instead of a defensive copy.
//
// The test is bounded by a fail-fast deadline so a regression that
// deadlocks fails loudly rather than hanging until the global Go test
// timeout, per .claude/rules/testing.md.
func TestMemoryStorage_DCRCredentials_ConcurrentAccess(t *testing.T) {
	withStorage(t, func(ctx context.Context, s *MemoryStorage) {
		const (
			workers      = 16
			opsPerWorker = 200
		)

		// Two key spaces: overlapping (every worker writes the same keys, so
		// the lock must serialise their writes) and disjoint (each worker has
		// its own key space, so reads never see another worker's writes).
		overlappingKey := func(i int) DCRKey {
			return DCRKey{
				Issuer:      "https://idp.example.com",
				UpstreamID:  "https://upstream.example.com",
				RedirectURI: "https://thv.example.com/oauth/callback",
				ScopesHash:  fmt.Sprintf("overlap-%d", i%4),
			}
		}
		disjointKey := func(worker, i int) DCRKey {
			return DCRKey{
				Issuer:      fmt.Sprintf("https://idp-%d.example.com", worker),
				UpstreamID:  "https://upstream.example.com",
				RedirectURI: "https://thv.example.com/oauth/callback",
				ScopesHash:  fmt.Sprintf("disjoint-%d", i),
			}
		}
		mkCreds := func(key DCRKey, clientID string) *DCRCredentials {
			return &DCRCredentials{
				Key:                   key,
				ClientID:              clientID,
				AuthorizationEndpoint: "https://idp.example.com/auth",
				TokenEndpoint:         "https://idp.example.com/token",
			}
		}

		var errCount int32
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func(worker int) {
				defer wg.Done()
				for i := 0; i < opsPerWorker; i++ {
					var key DCRKey
					if i%2 == 0 {
						key = overlappingKey(i)
					} else {
						key = disjointKey(worker, i)
					}
					if _, err := s.StoreDCRCredentialsIfAbsent(ctx, mkCreds(key, fmt.Sprintf("worker-%d-op-%d", worker, i))); err != nil {
						atomic.AddInt32(&errCount, 1)
					}
					// The disjoint Get must always hit (the goroutine that
					// just wrote owns this key); the overlapping Get may
					// miss if another worker happens to be mid-Store, but
					// that's not an error.
					if _, err := s.GetDCRCredentials(ctx, key); err != nil && i%2 != 0 {
						atomic.AddInt32(&errCount, 1)
					}
				}
			}(w)
		}

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for concurrent DCR Store/Get to finish; possible deadlock")
		}

		assert.Zero(t, atomic.LoadInt32(&errCount),
			"no Store or disjoint-Get should have errored under concurrent access")
	})
}

// TestScopesHash_StableAcrossPermutationAndDuplicates pins the canonical-form
// invariants of ScopesHash.
func TestScopesHash_StableAcrossPermutationAndDuplicates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a, b []string
	}{
		{"two-element permutation", []string{"openid", "profile"}, []string{"profile", "openid"}},
		{"three-element permutation", []string{"openid", "profile", "email"}, []string{"email", "openid", "profile"}},
		// OAuth scope sets are sets, not multisets (RFC 6749 §3.3); duplicates
		// must canonicalise to the same hash.
		{"single equals double duplicate", []string{"openid"}, []string{"openid", "openid"}},
		{"three with duplicate equals two unique", []string{"openid", "profile", "openid"}, []string{"openid", "profile"}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, ScopesHash(tc.a), ScopesHash(tc.b))
		})
	}
}

// TestScopesHash_NoCollisionFromBoundaryJoin guards against a regression in
// the canonical form: ["ab", "c"] and ["a", "bc"] must produce different
// hashes. The newline delimiter is what prevents the collision; this test
// exists to fail loudly if the canonical form is ever simplified.
func TestScopesHash_NoCollisionFromBoundaryJoin(t *testing.T) {
	t.Parallel()
	assert.NotEqual(t, ScopesHash([]string{"ab", "c"}), ScopesHash([]string{"a", "bc"}))
}

// TestScopesHash_DistinctForDistinctScopes pins that distinct non-empty
// scope sets hash to distinct values, while nil and empty slice canonicalise
// to the same value (both reduce to the empty canonical form).
func TestScopesHash_DistinctForDistinctScopes(t *testing.T) {
	t.Parallel()

	a := ScopesHash([]string{"openid"})
	b := ScopesHash([]string{"openid", "profile"})
	c := ScopesHash([]string{"profile"})
	d := ScopesHash(nil)
	e := ScopesHash([]string{})

	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, c)
	assert.NotEqual(t, b, c)
	assert.NotEqual(t, a, d)
	assert.Equal(t, d, e)
}

func TestMemoryStorage_ExchangeGrantContract(t *testing.T) {
	t.Parallel()
	runExchangeGrantStorageContract(t, func(t *testing.T) (ExchangeGrantStorage, func(time.Duration)) {
		t.Helper()
		clock := &manualClock{now: contractEpoch}
		s := NewMemoryStorage(withClientClock(clock.Now))
		t.Cleanup(func() { _ = s.Close() })
		return s, clock.Advance
	})
}

func TestMemoryStorage_UserIdentityContract(t *testing.T) {
	t.Parallel()
	runUserIdentityStorageContract(t, func(t *testing.T) UserStorage {
		t.Helper()
		s := NewMemoryStorage()
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}

func TestMemoryStorage_ExchangeGrantCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clock := &manualClock{now: contractEpoch}
	s := NewMemoryStorage(withClientClock(clock.Now))
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.CreateExchangeGrant(ctx, contractGrant("sig-1")))

	// The marker (10m + margin) ends before the record (1h).
	clock.Advance(11*time.Minute + ExchangeGrantMarkerMargin)
	s.cleanupExpired()
	s.mu.RLock()
	assert.Len(t, s.exchangeGrants, 1)
	assert.Empty(t, s.exchangeGrantJTIs)
	s.mu.RUnlock()

	clock.Advance(time.Hour)
	s.cleanupExpired()
	s.mu.RLock()
	assert.Empty(t, s.exchangeGrants)
	s.mu.RUnlock()
}

func TestMemoryStorage_ExchangeGrantMarkerHoldsSignature(t *testing.T) {
	t.Parallel()
	s := NewMemoryStorage()
	t.Cleanup(func() { _ = s.Close() })
	g := contractGrant("sig-1")
	g.SourceExpiresAt = time.Now().Add(time.Hour)
	g.ExpiresAt = time.Now().Add(time.Hour)
	require.NoError(t, s.CreateExchangeGrant(context.Background(), g))

	key := assertionJWTKey{purpose: "exchange-grant", issuer: g.SourceIssuer, jti: g.SourceJTI}
	s.mu.RLock()
	defer s.mu.RUnlock()
	assert.Equal(t, "sig-1", s.exchangeGrantJTIs[key].signature)
	assert.Empty(t, s.assertionJWTs, "ConsumeAssertionJWT state must stay untouched")
}

func TestMemoryStorage_ExchangeGrantChildrenWriteNoMarker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := NewMemoryStorage(withClientClock(newManualClock().Now))
	t.Cleanup(func() { _ = s.Close() })

	parent := contractGrant("parent")
	parent.SourceExpiresAt = newManualClock().Now().Add(10 * time.Minute)
	parent.ExpiresAt = newManualClock().Now().Add(time.Hour)
	require.NoError(t, s.CreateExchangeGrant(ctx, parent))
	for _, sig := range []string{"child-1", "child-2"} {
		c := contractChild(sig)
		c.ExpiresAt = parent.ExpiresAt
		require.NoError(t, s.CreateExchangeGrant(ctx, c))
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	assert.Len(t, s.exchangeGrants, 3)
	assert.Len(t, s.exchangeGrantJTIs, 1)
}

// TestMemoryStorage_RevokedGrant_RefusalWarns does not run in parallel: it
// swaps the global slog default.
//
//nolint:paralleltest // captures the process-global slog default
func TestMemoryStorage_RevokedGrant_RefusalWarns(t *testing.T) {
	logs := captureSlog(t)
	ctx := t.Context()
	s, clock := newRotatedMemoryStorage(t)
	clock.Advance(recentRotationWindow)
	require.NoError(t, s.DeleteRefreshTokenSession(ctx, "refresh-sig"))

	successor := newMockRequesterWithExpiration("request-123", testClient(), fosite.RefreshToken, clock.Now().Add(time.Hour))
	require.NoError(t, s.CreateRefreshTokenSession(ctx, "successor-sig", "", successor))
	_, err := s.GetRefreshTokenSession(ctx, "successor-sig", nil)
	require.ErrorIs(t, err, fosite.ErrInactiveToken)

	const msg = "refresh token of a revoked grant refused"
	require.Equal(t, 1, logs.logCount(slog.LevelWarn, msg))
	attrs := logs.attrsFor(slog.LevelWarn, msg)[0]
	assert.Equal(t, "request-123", attrs["request_id"])
	assert.Equal(t, testClient().GetID(), attrs["client_id"])
	assert.NotContains(t, attrs, "signature")
}
