// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

const (
	testAuthClientID    = "test-auth-client"
	testAuthRedirectURI = "http://localhost:8080/callback"
	testAuthIssuer      = "http://test-auth-issuer"
	testInternalState   = "internal-state-123"
)

// assertOAuthRateLimited checks the JSON 429 the token and device authorization
// endpoints write when the CIMD fetch limiter refuses a client lookup.
func assertOAuthRateLimited(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	require.Equal(t, "no-cache", rec.Header().Get("Pragma"))
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "temporarily_unavailable", body.Error)
}

// mockIDPProvider implements upstream.OAuth2Provider for testing.
type mockIDPProvider struct {
	providerType          upstream.ProviderType
	authorizationURL      string
	authURLErr            error
	exchangeResult        *upstream.Identity
	exchangeErr           error
	refreshTokens         *upstream.Tokens
	refreshErr            error
	capturedState         string
	capturedCode          string
	capturedCodeChallenge string
	capturedCodeVerifier  string
	capturedNonce         string
}

// Compile-time interface check.
var _ upstream.OAuth2Provider = (*mockIDPProvider)(nil)

func (m *mockIDPProvider) Type() upstream.ProviderType {
	if m.providerType == "" {
		return upstream.ProviderTypeOAuth2
	}
	return m.providerType
}

func (m *mockIDPProvider) AuthorizationURL(state, codeChallenge string, _ ...upstream.AuthorizationOption) (string, error) {
	m.capturedState = state
	m.capturedCodeChallenge = codeChallenge
	if m.authURLErr != nil {
		return "", m.authURLErr
	}
	return m.authorizationURL + "?state=" + state, nil
}

func (m *mockIDPProvider) ExchangeCodeForIdentity(_ context.Context, code, codeVerifier, nonce string) (*upstream.Identity, error) {
	m.capturedCode = code
	m.capturedCodeVerifier = codeVerifier
	m.capturedNonce = nonce
	if m.exchangeErr != nil {
		return nil, m.exchangeErr
	}
	return m.exchangeResult, nil
}

func (m *mockIDPProvider) RefreshTokens(_ context.Context, _, _ string) (*upstream.Tokens, error) {
	if m.refreshErr != nil {
		return nil, m.refreshErr
	}
	return m.refreshTokens, nil
}

// testStorageState holds the in-memory state for testing.
type testStorageState struct {
	pendingAuths       map[string]*storage.PendingAuthorization
	upstreamTokens     map[string]*storage.UpstreamTokens
	clients            map[string]oauth2.Client
	users              map[string]*storage.User
	providerIdentities map[string]*storage.ProviderIdentity // key: providerID:providerSubject
	authCodeSessions   map[string]oauth2.Requester          // authorize code sessions for token exchange
	refreshSessions    map[string]oauth2.Requester          // refresh token sessions for token exchange
	pkceSessions       map[string]oauth2.Requester          // PKCE sessions for token exchange
	idpTokenCount      int
	renewedClients     []string // client IDs passed to RenewClientTTL
	// getClientCalls records storage client lookups so route-boundary tests can
	// prove malformed requests are rejected before any lookup.
	getClientCalls int
	// clientErr, when set after setup, fails every later client lookup.
	clientErr error
	// Capture each context separately so assertions observe the context at the
	// storage call itself, including methods that may be called more than once.
	getAllUpstreamCtx    []context.Context
	getLatestUpstreamCtx []context.Context
	storeUpstreamCtx     []context.Context
	casUpstreamCtx       []context.Context
	deleteUpstreamCtx    []context.Context
	deleteForProviderCtx []context.Context
	// afterGetUpstream, when set, runs after every GetUpstreamTokens read so a
	// test can change the row between a read and the write that follows it.
	afterGetUpstream func()
	// afterGetUpstreamCalls maps a 1-based GetUpstreamTokens call number to a
	// function that runs after that call, like afterGetUpstream.
	afterGetUpstreamCalls map[int]func()
	// afterCASCalls maps a 1-based CompareAndSwapUpstreamTokens call number to a
	// function that runs after that call, so a test can change the row between
	// a lost swap and the re-read that follows it.
	afterCASCalls map[int]func()
	casCalls      int
	// getUpstreamErrs maps a 1-based GetUpstreamTokens call number to the error
	// that call returns (ErrExpired still returns the stored row).
	getUpstreamErrs  map[int]error
	getUpstreamCalls int
}

// baseTestSetupOption configures optional behavior overrides for baseTestSetup.
type baseTestSetupOption func(*baseTestSetupConfig)

type baseTestSetupConfig struct {
	deletePendingErr           error            // if non-nil, DeletePendingAuthorization always returns this error
	storePendingErr            error            // if non-nil, StorePendingAuthorization always returns this error
	getLatestUpstreamTokensErr error            // if non-nil, GetLatestUpstreamTokensForUser always returns this error
	createUserErr              error            // if non-nil, CreateUser always returns this error
	storeUpstreamTokensErr     error            // if non-nil, StoreUpstreamTokens always returns this error
	getAllUpstreamTokensErr    error            // if non-nil, GetAllUpstreamTokens returns this after getAllUpstreamErrAfter calls
	getAllUpstreamErrAfter     int              // number of GetAllUpstreamTokens calls that succeed before the error kicks in
	deleteForProviderErrs      map[string]error // per-provider error for DeleteUpstreamTokensForProvider
	getClientErr               error            // if non-nil, GetClient returns this after getClientErrAfter successful calls
	getProviderIdentityErr     error            // if non-nil, GetProviderIdentity returns this error
	getClientErrAfter          int              // number of GetClient calls that succeed before getClientErr kicks in
	userKeyedUpstreamMocks     bool             // wire GetUpstreamTokens and CompareAndSwapUpstreamTokens
	createAccessTokenErr       error            // if non-nil, CreateAccessTokenSession always returns this error
	getRefreshTokenErr         error            // if non-nil, GetRefreshTokenSession always returns this error
}

// withCreateAccessTokenSessionError makes every CreateAccessTokenSession call,
// which fosite makes inside NewAccessResponse, fail with err.
func withCreateAccessTokenSessionError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) { c.createAccessTokenErr = err }
}

// withGetRefreshTokenSessionError makes every GetRefreshTokenSession call,
// which fosite makes inside NewAccessRequest for a refresh grant, fail with err.
func withGetRefreshTokenSessionError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) { c.getRefreshTokenErr = err }
}

// withUserKeyedUpstreamMocks wires the single-row upstream token read and
// compare-and-swap expectations, which the carry-forward on user-keyed storage
// uses. Opt-in so a test can declare its own without being shadowed.
func withUserKeyedUpstreamMocks() baseTestSetupOption {
	return func(c *baseTestSetupConfig) { c.userKeyedUpstreamMocks = true }
}

func withDeletePendingError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) { c.deletePendingErr = err }
}

func withStorePendingError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.storePendingErr = err
	}
}

func withStoreUpstreamTokensError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.storeUpstreamTokensErr = err
	}
}

func withGetAllUpstreamTokensError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.getAllUpstreamTokensErr = err
	}
}

// withGetAllUpstreamTokensErrorAfterCalls makes GetAllUpstreamTokens return err starting
// with the (after+1)-th call, so a test can let the nextMissingUpstream read succeed and
// fail only the later verifyChainIdentity read.
func withGetAllUpstreamTokensErrorAfterCalls(after int, err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.getAllUpstreamTokensErr = err
		c.getAllUpstreamErrAfter = after
	}
}

// withDeleteUpstreamTokensForProviderError makes DeleteUpstreamTokensForProvider return
// err for the named provider only, so a test can exercise cleanupUpstreamTokens'
// warn-and-continue path while sibling providers still delete.
func withDeleteUpstreamTokensForProviderError(provider string, err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		if c.deleteForProviderErrs == nil {
			c.deleteForProviderErrs = make(map[string]error)
		}
		c.deleteForProviderErrs[provider] = err
	}
}

// withGetClientErrorAfterCalls makes GetClient return err starting with the
// (after+1)-th call, so a test can fail the GetClient inside writeAuthorizationResponse
// while the earlier GetClient that builds the error-redirect requester still succeeds.
func withGetClientErrorAfterCalls(after int, err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.getClientErr = err
		c.getClientErrAfter = after
	}
}

func withGetLatestUpstreamTokensError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.getLatestUpstreamTokensErr = err
	}
}

func withCreateUserError(err error) baseTestSetupOption {
	return func(c *baseTestSetupConfig) {
		c.createUserErr = err
	}
}

// baseTestSetup creates the shared test infrastructure (RSA keys, fosite provider, mock storage
// with all expectations wired, including upstream token mocks). Callers create the Handler.
func baseTestSetup(t *testing.T, opts ...baseTestSetupOption) (oauth2.Provider, *server.AuthorizationServerConfig, *mocks.MockStorage, *testStorageState) {
	t.Helper()

	var setupCfg baseTestSetupConfig
	for _, o := range opts {
		o(&setupCfg)
	}

	ctrl := gomock.NewController(t)
	t.Cleanup(func() {
		ctrl.Finish()
	})

	// Generate RSA key for testing
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)

	cfg := &server.AuthorizationServerParams{
		Issuer:               testAuthIssuer,
		AccessTokenLifespan:  time.Hour,
		RefreshTokenLifespan: time.Hour * 24,
		AuthCodeLifespan:     time.Minute * 10,
		HMACSecrets:          servercrypto.NewHMACSecrets(secret),
		SigningKeyID:         "test-key-1",
		SigningKeyAlgorithm:  "RS256",
		SigningKey:           rsaKey,
		AllowedAudiences:     []string{"https://api.example.com"},
	}

	oauth2Config, err := server.NewAuthorizationServerConfig(cfg)
	require.NoError(t, err)

	// Create mock storage with in-memory state
	storState := &testStorageState{
		pendingAuths:       make(map[string]*storage.PendingAuthorization),
		upstreamTokens:     make(map[string]*storage.UpstreamTokens),
		clients:            make(map[string]oauth2.Client),
		users:              make(map[string]*storage.User),
		providerIdentities: make(map[string]*storage.ProviderIdentity),
		authCodeSessions:   make(map[string]oauth2.Requester),
		refreshSessions:    make(map[string]oauth2.Requester),
		pkceSessions:       make(map[string]oauth2.Requester),
	}

	stor := mocks.NewMockStorage(ctrl)

	// Register a test client (public client for PKCE)
	testClient := &oauth2.DefaultClient{
		ID:            testAuthClientID,
		RedirectURIs:  []string{testAuthRedirectURI},
		ResponseTypes: []string{"code"},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		Scopes:        []string{"openid", "profile", "email", "offline_access"},
		Audience:      []string{"https://api.example.com"},
		Public:        true,
	}
	storState.clients[testAuthClientID] = testClient

	// Setup mock expectations for GetClient. Looks up storState.clients so tests
	// can register additional clients (e.g. a loopback client under its own ID)
	// after baseTestSetup returns.
	stor.EXPECT().GetClient(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, id string) (oauth2.Client, error) {
		storState.getClientCalls++
		if storState.clientErr != nil {
			return nil, storState.clientErr
		}
		if setupCfg.getClientErr != nil && storState.getClientCalls > setupCfg.getClientErrAfter {
			return nil, setupCfg.getClientErr
		}
		if c, ok := storState.clients[id]; ok {
			return c, nil
		}
		return nil, oauth2.ErrNotFound
	}).AnyTimes()

	// Token issuance renews the public client's registration TTL (best-effort).
	// Record the calls so tests can assert the renewal fired on success.
	stor.EXPECT().RenewClientTTL(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, c oauth2.Client) error {
			storState.renewedClients = append(storState.renewedClients, c.GetID())
			return nil
		}).AnyTimes()

	// Setup mock expectations for pending authorization storage
	if setupCfg.storePendingErr != nil {
		// StorePendingAuthorization always fails with the configured error
		stor.EXPECT().StorePendingAuthorization(gomock.Any(), gomock.Any(), gomock.Any()).
			Return(setupCfg.storePendingErr).AnyTimes()
	} else {
		stor.EXPECT().StorePendingAuthorization(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, state string, pending *storage.PendingAuthorization) error {
				if state == "" {
					return storage.ErrNotFound
				}
				if pending == nil {
					return storage.ErrNotFound
				}
				storState.pendingAuths[state] = pending
				return nil
			}).AnyTimes()
	}

	stor.EXPECT().LoadPendingAuthorization(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, state string) (*storage.PendingAuthorization, error) {
			if p, ok := storState.pendingAuths[state]; ok {
				return p, nil
			}
			return nil, storage.ErrNotFound
		}).AnyTimes()

	// CallbackHandler falls back to LoadPendingDeviceLogin when a state
	// doesn't match a pending OAuth-client authorization (see that
	// function's doc comment) -- no test using this mock exercises the
	// device flow's login callback, so this always misses.
	stor.EXPECT().LoadPendingDeviceLogin(gomock.Any(), gomock.Any()).Return(
		nil, storage.ErrNotFound).AnyTimes()

	stor.EXPECT().DeletePendingAuthorization(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, state string) error {
			if setupCfg.deletePendingErr != nil {
				return setupCfg.deletePendingErr
			}
			if _, ok := storState.pendingAuths[state]; !ok {
				return storage.ErrNotFound
			}
			delete(storState.pendingAuths, state)
			return nil
		}).AnyTimes()

	// Setup mock expectations for authorization code storage (needed by fosite)
	stor.EXPECT().CreateAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string, req oauth2.Requester) error {
			storState.authCodeSessions[code] = req
			return nil
		}).AnyTimes()
	stor.EXPECT().GetAuthorizeCodeSession(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string, _ oauth2.Session) (oauth2.Requester, error) {
			if req, ok := storState.authCodeSessions[code]; ok {
				return req, nil
			}
			return nil, oauth2.ErrNotFound
		}).AnyTimes()
	stor.EXPECT().InvalidateAuthorizeCodeSession(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string) error {
			delete(storState.authCodeSessions, code)
			return nil
		}).AnyTimes()

	// Setup mock expectations for PKCE storage
	stor.EXPECT().CreatePKCERequestSession(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string, req oauth2.Requester) error {
			storState.pkceSessions[code] = req
			return nil
		}).AnyTimes()
	stor.EXPECT().SetPKCEChallengeUsed(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	stor.EXPECT().GetPKCERequestSession(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string, _ oauth2.Session) (oauth2.Requester, error) {
			if req, ok := storState.pkceSessions[code]; ok {
				return req, nil
			}
			return nil, oauth2.ErrNotFound
		}).AnyTimes()
	stor.EXPECT().DeletePKCERequestSession(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, code string) error {
			delete(storState.pkceSessions, code)
			return nil
		}).AnyTimes()

	// Setup mock expectations for access token storage (needed by fosite for token generation)
	stor.EXPECT().CreateAccessTokenSession(gomock.Any(), gomock.Any(), gomock.Any()).Return(setupCfg.createAccessTokenErr).AnyTimes()
	stor.EXPECT().GetAccessTokenSession(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, oauth2.ErrNotFound).AnyTimes()
	stor.EXPECT().DeleteAccessTokenSession(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	stor.EXPECT().RevokeAccessToken(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	// Setup mock expectations for refresh token storage (needed by fosite for token generation)
	stor.EXPECT().CreateRefreshTokenSession(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, signature, _ string, req oauth2.Requester) error {
			storState.refreshSessions[signature] = req
			return nil
		}).AnyTimes()
	stor.EXPECT().GetRefreshTokenSession(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, signature string, _ oauth2.Session) (oauth2.Requester, error) {
			if setupCfg.getRefreshTokenErr != nil {
				return nil, setupCfg.getRefreshTokenErr
			}
			if req, ok := storState.refreshSessions[signature]; ok {
				return req, nil
			}
			return nil, oauth2.ErrNotFound
		}).AnyTimes()
	stor.EXPECT().DeleteRefreshTokenSession(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, signature string) error {
			delete(storState.refreshSessions, signature)
			return nil
		}).AnyTimes()
	stor.EXPECT().RevokeRefreshToken(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	stor.EXPECT().RotateRefreshToken(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	// Setup mock expectations for user storage (needed by UserResolver)
	if setupCfg.createUserErr != nil {
		// CreateUser always fails with the configured error
		stor.EXPECT().CreateUser(gomock.Any(), gomock.Any()).Return(setupCfg.createUserErr).AnyTimes()
	} else {
		stor.EXPECT().CreateUser(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, user *storage.User) error {
				storState.users[user.ID] = user
				return nil
			}).AnyTimes()
	}

	stor.EXPECT().GetUser(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, id string) (*storage.User, error) {
			if user, ok := storState.users[id]; ok {
				return user, nil
			}
			return nil, storage.ErrNotFound
		}).AnyTimes()

	stor.EXPECT().GetProviderIdentity(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, providerID, providerSubject string) (*storage.ProviderIdentity, error) {
			if setupCfg.getProviderIdentityErr != nil {
				return nil, setupCfg.getProviderIdentityErr
			}
			key := providerID + ":" + providerSubject
			if identity, ok := storState.providerIdentities[key]; ok {
				return identity, nil
			}
			return nil, storage.ErrNotFound
		}).AnyTimes()

	stor.EXPECT().CreateProviderIdentity(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, identity *storage.ProviderIdentity) error {
			key := identity.ProviderID + ":" + identity.ProviderSubject
			storState.providerIdentities[key] = identity
			return nil
		}).AnyTimes()

	stor.EXPECT().UpdateProviderIdentityLastUsed(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, providerID, providerSubject string, lastUsedAt time.Time) error {
			key := providerID + ":" + providerSubject
			if identity, ok := storState.providerIdentities[key]; ok {
				identity.LastUsedAt = lastUsedAt
				return nil
			}
			return storage.ErrNotFound
		}).AnyTimes()

	stor.EXPECT().DeleteUser(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, id string) error {
			if _, ok := storState.users[id]; !ok {
				return storage.ErrNotFound
			}
			delete(storState.users, id)
			return nil
		}).AnyTimes()

	// Setup mock expectations for upstream tokens storage.
	// Keyed by "sessionID:providerName" to support multiple providers per session.
	stor.EXPECT().StoreUpstreamTokens(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, sessionID, providerName string, tokens *storage.UpstreamTokens) error {
			storState.storeUpstreamCtx = append(storState.storeUpstreamCtx, ctx)
			if setupCfg.storeUpstreamTokensErr != nil {
				return setupCfg.storeUpstreamTokensErr
			}
			key := sessionID + ":" + providerName
			storState.upstreamTokens[key] = tokens
			storState.idpTokenCount++
			return nil
		}).AnyTimes()

	if setupCfg.userKeyedUpstreamMocks {
		stor.EXPECT().GetUpstreamTokens(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, sessionID, providerName string) (*storage.UpstreamTokens, error) {
				storState.getUpstreamCalls++
				injected := storState.getUpstreamErrs[storState.getUpstreamCalls]
				row, ok := storState.upstreamTokens[sessionID+":"+providerName]
				if afterRead := storState.afterGetUpstream; afterRead != nil {
					defer afterRead()
				}
				if afterRead := storState.afterGetUpstreamCalls[storState.getUpstreamCalls]; afterRead != nil {
					defer afterRead()
				}
				if injected != nil && (!errors.Is(injected, storage.ErrExpired) || !ok) {
					return nil, injected
				}
				if !ok {
					return nil, storage.ErrNotFound
				}
				cp := *row
				return &cp, injected
			}).AnyTimes()

		// Same contract as the real backends: write only when the stored refresh
		// token equals expected ("" also matches an absent row).
		stor.EXPECT().CompareAndSwapUpstreamTokens(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(ctx context.Context, sessionID, providerName, expected string, tokens *storage.UpstreamTokens) error {
				storState.casCalls++
				storState.casUpstreamCtx = append(storState.casUpstreamCtx, ctx)
				if afterCAS := storState.afterCASCalls[storState.casCalls]; afterCAS != nil {
					defer afterCAS()
				}
				key := sessionID + ":" + providerName
				current := ""
				if row, ok := storState.upstreamTokens[key]; ok {
					current = row.RefreshToken
				}
				if current != expected {
					return storage.ErrConcurrentRefresh
				}
				storState.upstreamTokens[key] = tokens
				return nil
			}).AnyTimes()
	}

	stor.EXPECT().DeleteUpstreamTokens(gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, sessionID string) error {
			// DeleteUpstreamTokens takes only (ctx, sessionID) — no tokens argument
			// to carry the user — so a context-keyed storage decorator can resolve
			// the user only from ctx. Capture the ctx so a test can assert the
			// callback placed the canonical user into it before this delete runs.
			storState.deleteUpstreamCtx = append(storState.deleteUpstreamCtx, ctx)
			for key := range storState.upstreamTokens {
				if len(key) > len(sessionID) && key[:len(sessionID)+1] == sessionID+":" {
					delete(storState.upstreamTokens, key)
				}
			}
			return nil
		}).AnyTimes()

	stor.EXPECT().DeleteUpstreamTokensForProvider(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, sessionID, providerName string) error {
			// DeleteUpstreamTokensForProvider takes (ctx, sessionID, providerName) but
			// still carries no tokens argument, so a context-keyed storage decorator
			// resolves the user from ctx exactly as DeleteUpstreamTokens does. Capture
			// the ctx here too so the callback's per-provider cleanup path is covered by
			// the same context-placement assertions.
			storState.deleteForProviderCtx = append(storState.deleteForProviderCtx, ctx)
			// Mirror the real backends, which reject an empty session or provider rather
			// than deleting; cleanupUpstreamTokens filters empty names, so this only
			// fires if a future caller bug lets one through.
			if sessionID == "" || providerName == "" {
				return oauth2.ErrInvalidRequest
			}
			if err := setupCfg.deleteForProviderErrs[providerName]; err != nil {
				return err
			}
			// Deleting an absent row is a no-op.
			delete(storState.upstreamTokens, sessionID+":"+providerName)
			return nil
		}).AnyTimes()

	getAllUpstreamCalls := 0
	stor.EXPECT().GetAllUpstreamTokens(gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, sessionID string) (map[string]*storage.UpstreamTokens, error) {
			// GetAllUpstreamTokens takes only (ctx, sessionID) — no tokens argument to
			// carry the user — so a user-keyed storage decorator can resolve the user
			// only from ctx. Capture the ctx here so a test can assert the callback
			// placed the canonical user into it before this read runs.
			storState.getAllUpstreamCtx = append(storState.getAllUpstreamCtx, ctx)
			getAllUpstreamCalls++
			if setupCfg.getAllUpstreamTokensErr != nil && getAllUpstreamCalls > setupCfg.getAllUpstreamErrAfter {
				return nil, setupCfg.getAllUpstreamTokensErr
			}
			result := make(map[string]*storage.UpstreamTokens)
			prefix := sessionID + ":"
			for key, tokens := range storState.upstreamTokens {
				if len(key) > len(prefix) && key[:len(prefix)] == prefix {
					result[tokens.ProviderID] = tokens
				}
			}
			return result, nil
		}).AnyTimes()

	stor.EXPECT().
		GetLatestUpstreamTokensForUser(gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, userID, providerID string) (*storage.UpstreamTokens, error) {
			storState.getLatestUpstreamCtx = append(storState.getLatestUpstreamCtx, ctx)
			if setupCfg.getLatestUpstreamTokensErr != nil {
				return nil, setupCfg.getLatestUpstreamTokensErr
			}
			var winner *storage.UpstreamTokens
			for _, t := range storState.upstreamTokens {
				if t == nil || t.UserID != userID || t.ProviderID != providerID {
					continue
				}
				if winner == nil || t.ExpiresAt.After(winner.ExpiresAt) {
					winner = t
				}
			}
			if winner == nil {
				return nil, storage.ErrNotFound
			}
			return winner, nil
		}).
		AnyTimes()

	// Create OAuth2 provider with authorization code support
	jwtStrategy, err := server.NewSigner(oauth2Config.SigningKey).AccessTokenStrategy(oauth2Config.Config, false)
	require.NoError(t, err)

	provider := compose.Compose(
		oauth2Config.Config,
		stor,
		&compose.CommonStrategy{CoreStrategy: jwtStrategy},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2PKCEFactory,
	)

	return provider, oauth2Config, stor, storState
}

// handlerTestSetup creates a test setup with all dependencies including an upstream provider.
// Any baseTestSetupOption values are forwarded to baseTestSetup.
func handlerTestSetup(t *testing.T, opts ...baseTestSetupOption) (*Handler, *testStorageState, *mockIDPProvider) {
	t.Helper()

	provider, oauth2Config, stor, storState := baseTestSetup(t, opts...)

	mockUpstream := &mockIDPProvider{
		providerType:     upstream.ProviderTypeOAuth2,
		authorizationURL: "https://idp.example.com/authorize",
		exchangeResult: &upstream.Identity{
			Tokens: &upstream.Tokens{
				AccessToken:  "upstream-access-token",
				RefreshToken: "upstream-refresh-token",
				IDToken:      "upstream-id-token",
				ExpiresAt:    time.Now().Add(time.Hour),
			},
			Subject: "user-123",
		},
	}

	upstreams := []NamedUpstream{{Name: "test-upstream", Provider: mockUpstream}}
	handler, err := NewHandler(provider, oauth2Config, stor, upstreams)
	require.NoError(t, err)

	return handler, storState, mockUpstream
}

// multiUpstreamProviders builds the two mock IdP providers ("provider-1" and
// "provider-2") and the NamedUpstream slice shared by the multi-upstream setups.
func multiUpstreamProviders() (*mockIDPProvider, *mockIDPProvider, []NamedUpstream) {
	mockProvider1 := &mockIDPProvider{
		providerType:     upstream.ProviderTypeOAuth2,
		authorizationURL: "https://idp1.example.com/authorize",
		exchangeResult: &upstream.Identity{
			Tokens: &upstream.Tokens{
				AccessToken:  "provider1-access-token",
				RefreshToken: "provider1-refresh-token",
				IDToken:      "provider1-id-token",
				ExpiresAt:    time.Now().Add(time.Hour),
			},
			Subject: "user-from-provider1",
			Name:    "First Leg User",
			Email:   "firstleg@example.com",
		},
	}

	mockProvider2 := &mockIDPProvider{
		providerType:     upstream.ProviderTypeOAuth2,
		authorizationURL: "https://idp2.example.com/authorize",
		exchangeResult: &upstream.Identity{
			Tokens: &upstream.Tokens{
				AccessToken:  "provider2-access-token",
				RefreshToken: "provider2-refresh-token",
				IDToken:      "provider2-id-token",
				ExpiresAt:    time.Now().Add(time.Hour),
			},
			Subject: "user-from-provider2",
			Name:    "Second Leg User",
			Email:   "secondleg@example.com",
		},
	}

	upstreams := []NamedUpstream{
		{Name: "provider-1", Provider: mockProvider1},
		{Name: "provider-2", Provider: mockProvider2, CallbackRoute: CallbackPath + "/provider-2"},
	}
	return mockProvider1, mockProvider2, upstreams
}

// multiUpstreamTestSetup creates a test setup with two upstream providers ("provider-1" and "provider-2")
// for testing multi-upstream authorization chain logic. Any Option values are forwarded to NewHandler.
func multiUpstreamTestSetup(t *testing.T, opts ...Option) (*Handler, *testStorageState, *mockIDPProvider, *mockIDPProvider) {
	t.Helper()

	provider, oauth2Config, stor, storState := baseTestSetup(t)
	mockProvider1, mockProvider2, upstreams := multiUpstreamProviders()
	handler, err := NewHandler(provider, oauth2Config, stor, upstreams, opts...)
	require.NoError(t, err)

	return handler, storState, mockProvider1, mockProvider2
}

// multiUpstreamTestSetupWithStorage is multiUpstreamTestSetup with storage-behavior
// overrides (error injection) threaded into baseTestSetup, so a test can drive the
// callback's cleanup paths (store failure, chain-read failure, per-provider delete
// failure) on a real two-upstream chain.
func multiUpstreamTestSetupWithStorage(t *testing.T, storageOpts ...baseTestSetupOption) (*Handler, *testStorageState, *mockIDPProvider, *mockIDPProvider) {
	t.Helper()

	provider, oauth2Config, stor, storState := baseTestSetup(t, storageOpts...)
	mockProvider1, mockProvider2, upstreams := multiUpstreamProviders()
	handler, err := NewHandler(provider, oauth2Config, stor, upstreams)
	require.NoError(t, err)

	return handler, storState, mockProvider1, mockProvider2
}

// approveConsent submits the approval form from an authorize response.
func approveConsent(t *testing.T, handler *Handler, page *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	require.Equal(t, http.StatusOK, page.Code)
	_, rest, ok := strings.Cut(page.Body.String(), `name="handle" value="`)
	require.True(t, ok, "consent handle missing")
	handle, _, ok := strings.Cut(rest, `"`)
	require.True(t, ok)
	form := "handle=" + handle + "&decision=approve"
	req := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", testAuthIssuer)
	for _, cookie := range page.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ConsentHandler(rec, req)
	return rec
}

// testBindingSecure reports the cookie shape the shared test handler emits:
// testAuthIssuer is plain http and no test overrides the authorize base URL,
// so the unprefixed, non-Secure shape.
func testBindingSecure() bool {
	return strings.HasPrefix(testAuthIssuer, "https://")
}

// bindPending seeds pending under state in storState with a fresh browser
// binding, mirroring what AuthorizeHandler (or the previous chain leg) does,
// and returns the cookie a callback for that state must carry. Callback tests
// seed storage directly, so they need this to pass verifyBrowserBinding.
func bindPending(t *testing.T, storState *testStorageState, state string, pending *storage.PendingAuthorization) *http.Cookie {
	t.Helper()
	binding := newBrowserBinding()
	pending.BrowserBindingHash = binding.hash
	pending.ConsentStage = storage.ConsentStageApproved
	storState.pendingAuths[state] = pending
	return &http.Cookie{Name: browserBindingCookieName(state, testBindingSecure()), Value: binding.value}
}

// bindConnectPending is bindPending for a connect record, which has no client
// and so no consent stage.
func bindConnectPending(
	t *testing.T, storState *testStorageState, state string, pending *storage.PendingAuthorization,
) *http.Cookie {
	t.Helper()
	cookie := bindPending(t, storState, state, pending)
	pending.ConsentStage = ""
	return cookie
}

// newCallbackRequest builds GET /oauth/callback?<query> carrying cookies.
func newCallbackRequest(query string, cookies ...*http.Cookie) *http.Request {
	return newCallbackRequestAt(CallbackPath, query, cookies...)
}

// newCallbackRequestAt builds GET <route>?<query> carrying cookies, with the
// request id auditTestRequestID on its context as the server's request id
// middleware would set it. Any GET route works, the connect entry point
// included.
func newCallbackRequestAt(route, query string, cookies ...*http.Cookie) *http.Request {
	req := httptest.NewRequest(http.MethodGet, route+"?"+query, nil)
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), auditTestRequestID))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// perUpstreamRoute is the default callback route of the upstream at index i:
// CallbackPath for the first and CallbackPath+"/{name}" for every later one.
func perUpstreamRoute(i int, name string) string {
	if i == 0 {
		return CallbackPath
	}
	return CallbackPath + "/" + name
}

// newLegCallbackRequest builds the callback request for a leg sent to the
// upstream named name: GET <route>?<query>, where route is that upstream's
// callback route on h, the one an honest upstream returns the browser to.
func newLegCallbackRequest(t *testing.T, h *Handler, name, query string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	for i := range h.upstreams {
		if h.upstreams[i].Name == name {
			return newCallbackRequestAt(h.upstreams[i].callbackRoute(), query, cookies...)
		}
	}
	require.Failf(t, "unknown upstream", "no upstream named %q", name)
	return nil
}

// bindingCookieFrom returns the browser-binding cookie that a redirect to an
// upstream set for state, or fails the test when the response carries none.
func bindingCookieFrom(t *testing.T, rec *httptest.ResponseRecorder, state string) *http.Cookie {
	t.Helper()
	name := browserBindingCookieName(state, testBindingSecure())
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	require.Failf(t, "browser binding cookie not set", "no cookie named %s in response", name)
	return nil
}
