// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package deviceflow

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/authserver/server"
	"github.com/stacklok/toolhive/pkg/authserver/server/session"
	authstorage "github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/storage/mocks"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

const (
	testClientID  = "test-client"
	testDeviceURI = "https://as.example.com"
)

// newTestFositeConfig returns a minimal *oauth2.Config supplying the
// AccessTokenLifespan/RefreshTokenLifespan the deviceFlowConfig interface needs.
func newTestFositeConfig() *oauth2.Config {
	return &oauth2.Config{
		AccessTokenLifespan:  time.Hour,
		RefreshTokenLifespan: 24 * time.Hour,
		GlobalSecret:         []byte("01234567890123456789012345678901"),
	}
}

// newTestStrategyAndStorage builds a real fosite CoreStrategy (JWT access
// tokens over an HMAC core, mirroring createProvider in server_impl.go) and
// uses storage.NewMemoryStorage() as the CoreStorage, so PopulateTokenEndpointResponse
// exercises real token issuance rather than a stub.
func newTestStrategyAndStorage(t *testing.T, cfg *oauth2.Config) (hoauth2.CoreStrategy, *authstorage.MemoryStorage) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer := server.NewSigner(&jose.JSONWebKey{Key: rsaKey, KeyID: "device-test-key", Algorithm: "RS256", Use: "sig"})
	jwtStrategy, err := signer.AccessTokenStrategy(cfg, false)
	require.NoError(t, err)
	stor := authstorage.NewMemoryStorage()
	return &compose.CommonStrategy{CoreStrategy: jwtStrategy}, stor
}

func newDeviceCodeRequester(clientGrantTypes oauth2.Arguments, deviceCode string) *oauth2.AccessRequest {
	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeDeviceCode}
	req.Client = &oauth2.DefaultClient{
		ID:         testClientID,
		GrantTypes: clientGrantTypes,
		Scopes:     oauth2.Arguments{"openid", "profile"},
		Public:     false,
	}
	req.Form = map[string][]string{"device_code": {deviceCode}}
	return req
}

func TestCanHandleTokenEndpointRequest(t *testing.T) {
	t.Parallel()
	h := &Handler{}

	req := oauth2.NewAccessRequest(&session.Session{})
	req.GrantTypes = oauth2.Arguments{oauthproto.GrantTypeDeviceCode}
	assert.True(t, h.CanHandleTokenEndpointRequest(context.Background(), req))

	other := oauth2.NewAccessRequest(&session.Session{})
	other.GrantTypes = oauth2.Arguments{"authorization_code"}
	assert.False(t, h.CanHandleTokenEndpointRequest(context.Background(), other))
}

func TestCanSkipClientAuth(t *testing.T) {
	t.Parallel()
	h := &Handler{}
	assert.False(t, h.CanSkipClientAuth(context.Background(), nil))
}

func fullGrantTypes() oauth2.Arguments {
	return oauth2.Arguments{oauthproto.GrantTypeDeviceCode, oauthproto.GrantTypeRefreshToken}
}

func TestHandleTokenEndpointRequest_Pending(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	require.NoError(t, stor.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: testClientID,
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "authorization_pending", rfcErr.ErrorField)
}

func TestHandleTokenEndpointRequest_Denied(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	require.NoError(t, stor.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: testClientID,
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	require.NoError(t, stor.MarkDeviceRequestDenied(context.Background(), "dc-1"))
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "access_denied", rfcErr.ErrorField)
}

func TestHandleTokenEndpointRequest_UnknownDeviceCode(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(fullGrantTypes(), "does-not-exist")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "invalid_grant", rfcErr.ErrorField)
}

func TestHandleTokenEndpointRequest_WrongClient(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	require.NoError(t, stor.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: "someone-else",
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	// Same code as "unknown" — must not leak that the device_code exists for
	// a different client.
	assert.Equal(t, "invalid_grant", rfcErr.ErrorField)
}

func TestHandleTokenEndpointRequest_Expired(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	mockStor := mocks.NewMockDeviceCodeStorage(ctrl)
	mockStor.EXPECT().LoadDeviceRequestByDeviceCode(gomock.Any(), "dc-1").Return(nil, authstorage.ErrExpired)

	h := &Handler{DeviceStorage: mockStor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "expired_token", rfcErr.ErrorField)
}

func TestHandleTokenEndpointRequest_SlowDown(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	require.NoError(t, stor.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: testClientID,
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	require.NoError(t, stor.UpdateDeviceRequestLastPolledAt(context.Background(), "dc-1", time.Now()))
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Hour}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "slow_down", rfcErr.ErrorField)

	// The poll must still have been recorded even though it was too fast.
	device, loadErr := stor.LoadDeviceRequestByDeviceCode(context.Background(), "dc-1")
	require.NoError(t, loadErr)
	assert.WithinDuration(t, time.Now(), device.LastPolledAt, 5*time.Second)
}

func TestHandleTokenEndpointRequest_ClientNotRegisteredForGrant(t *testing.T) {
	t.Parallel()
	stor := authstorage.NewMemoryStorage()
	h := &Handler{DeviceStorage: stor, Config: newTestFositeConfig(), MinInterval: time.Second}
	req := newDeviceCodeRequester(oauth2.Arguments{}, "dc-1")

	err := h.HandleTokenEndpointRequest(context.Background(), req)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "unauthorized_client", rfcErr.ErrorField)
}

// TestAuthorizedFlow_IssuesTokensAndIsSingleUse covers the authorized path
// end to end: HandleTokenEndpointRequest attaches a session and consumes the
// device_code, PopulateTokenEndpointResponse issues both an access and a
// refresh token with the stored scopes/audience, and a second attempt to
// redeem the same device_code fails with invalid_grant.
func TestAuthorizedFlow_IssuesTokensAndIsSingleUse(t *testing.T) {
	t.Parallel()
	fositeCfg := newTestFositeConfig()
	strategy, coreStorage := newTestStrategyAndStorage(t, fositeCfg)

	require.NoError(t, coreStorage.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: testClientID,
		Scopes: []string{"openid"}, Audience: []string{testDeviceURI},
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	require.NoError(t, coreStorage.MarkDeviceRequestAuthorized(
		context.Background(), "dc-1", authstorage.DeviceAuthorization{
			UserID: "user-1", UserName: "Ada Lovelace", UserEmail: "ada@example.com", SessionID: "session-1",
		}))

	h := &Handler{
		DeviceStorage: coreStorage,
		CoreStorage:   coreStorage,
		Strategy:      strategy,
		Config:        fositeCfg,
		MinInterval:   time.Second,
	}
	req := newDeviceCodeRequester(fullGrantTypes(), "dc-1")

	require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))
	assert.ElementsMatch(t, []string{"openid"}, []string(req.GetGrantedScopes()))
	assert.ElementsMatch(t, []string{testDeviceURI}, []string(req.GetGrantedAudience()))

	responder := oauth2.NewAccessResponse()
	require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), req, responder))
	assert.NotEmpty(t, responder.GetAccessToken())
	assert.Equal(t, "bearer", responder.GetTokenType())
	assert.NotEmpty(t, responder.GetExtra("refresh_token"))

	// The device_code has been consumed: a second redemption attempt fails.
	req2 := newDeviceCodeRequester(fullGrantTypes(), "dc-1")
	err := h.HandleTokenEndpointRequest(context.Background(), req2)
	require.Error(t, err)
	rfcErr := oauth2.ErrorToRFC6749Error(err)
	assert.Equal(t, "invalid_grant", rfcErr.ErrorField)
}

// TestAuthorizedFlow_NoRefreshTokenWithoutGrant confirms a client not
// registered for the refresh_token grant receives an access token only.
func TestAuthorizedFlow_NoRefreshTokenWithoutGrant(t *testing.T) {
	t.Parallel()
	fositeCfg := newTestFositeConfig()
	strategy, coreStorage := newTestStrategyAndStorage(t, fositeCfg)

	require.NoError(t, coreStorage.StoreDeviceRequest(context.Background(), &authstorage.DeviceRequest{
		DeviceCode: "dc-1", UserCode: "AAAA-BBBB", ClientID: testClientID,
		Status: authstorage.DeviceRequestStatusPending, CreatedAt: time.Now(),
	}))
	require.NoError(t, coreStorage.MarkDeviceRequestAuthorized(
		context.Background(), "dc-1", authstorage.DeviceAuthorization{UserID: "user-1", SessionID: "session-1"}))

	h := &Handler{
		DeviceStorage: coreStorage,
		CoreStorage:   coreStorage,
		Strategy:      strategy,
		Config:        fositeCfg,
		MinInterval:   time.Second,
	}
	req := newDeviceCodeRequester(oauth2.Arguments{oauthproto.GrantTypeDeviceCode}, "dc-1")

	require.NoError(t, h.HandleTokenEndpointRequest(context.Background(), req))

	responder := oauth2.NewAccessResponse()
	require.NoError(t, h.PopulateTokenEndpointResponse(context.Background(), req, responder))
	assert.NotEmpty(t, responder.GetAccessToken())
	assert.Empty(t, responder.GetExtra("refresh_token"))
}
