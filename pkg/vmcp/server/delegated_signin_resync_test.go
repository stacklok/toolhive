// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	vmcpclient "github.com/stacklok/toolhive/pkg/vmcp/client"
)

const resyncSignInTool = credentialProvider + "_sign_in"

type signInResyncFixture struct {
	as      *runner.EmbeddedAuthServer
	stor    storage.UpstreamTokenStorage
	backend *credentialBackend
	handler http.Handler
}

// newSignInResyncFixture builds a vMCP with sign-in tools enabled over one
// backend whose provider credential the test seeds or removes.
func newSignInResyncFixture(t *testing.T) *signInResyncFixture {
	t.Helper()
	as, _ := newCredentialAuthServer(t, credentialIssuer, runner.WithUserKeyedUpstreamStorage())
	stor := as.IDPTokenStorage()
	backend := newCredentialBackend(t, credentialProvider, "tool-a")
	reader := upstreamtoken.NewInProcessService(stor, as.UpstreamTokenRefresher())
	strategy := strategies.NewUpstreamInjectStrategy(strategies.WithUserCredentialReader(reader))

	outgoing := vmcpauth.NewDefaultOutgoingAuthRegistry()
	require.NoError(t, outgoing.RegisterStrategy(strategy.Name(), strategy))
	client, err := vmcpclient.NewHTTPBackendClient(outgoing)
	require.NoError(t, err)
	resolver, err := aggregator.NewPriorityConflictResolver([]string{backend.backend.Name})
	require.NoError(t, err)
	view := &uncachedView{Aggregator: aggregator.NewDefaultAggregator(client, resolver, nil, nil,
		aggregator.WithSignInTools(nil))}

	handler := newCredentialVMCPConfigured(t, nil, credentialIncoming(t, as, reader, credentialIssuer), strategy, view,
		backend.backend)
	return &signInResyncFixture{as: as, stor: stor, backend: backend, handler: handler}
}

// uncachedView marks every view as having a pending backend, which the server's
// capability cache never stores. Without it a view cached while the user is
// connected would outlive a lapse for the cache TTL and hide it from the core.
type uncachedView struct{ aggregator.Aggregator }

func (v *uncachedView) AggregateCapabilities(
	ctx context.Context, backends []vmcp.Backend,
) (*aggregator.AggregatedCapabilities, error) {
	agg, err := v.Aggregator.AggregateCapabilities(ctx, backends)
	if err != nil {
		return nil, err
	}
	if agg.Pending == nil {
		agg.Pending = map[string]*authtypes.DelegatedAuthRequiredError{}
	}
	agg.Pending["uncached"] = authtypes.NewDelegatedAuthRequiredError("uncached", nil)
	return agg, nil
}

func (f *signInResyncFixture) rpc(t *testing.T, nonce string) credentialRPC {
	t.Helper()
	claims := delegatedClaims()
	claims["nonce"] = nonce
	return credentialRPC{
		handler: f.handler, token: signCredentialToken(t, f.as, credentialIssuer, claims),
		version: mcpparser.MCPVersionLegacy,
	}
}

func (f *signInResyncFixture) removeCredential(t *testing.T) {
	t.Helper()
	ctx := identity.WithCanonicalUser(t.Context(), credentialUser)
	require.NoError(t, f.stor.DeleteUpstreamTokensForProvider(ctx, "", credentialProvider))
}

func requireCalled(t *testing.T, response *httptest.ResponseRecorder, want string) {
	t.Helper()
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), want)
}

func TestSignInResync_AfterConnect(t *testing.T) {
	t.Parallel()
	f := newSignInResyncFixture(t)
	rpc := f.rpc(t, "one")
	rpc.open(t)
	require.Equal(t, []string{resyncSignInTool}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	notified := f.listenForListChanged(t, rpc)
	seedCredential(t, f.stor, credentialUser, credentialProvider, credentialToken)
	response := rpc.call(t, resyncSignInTool, nil)
	requireCalled(t, response, "No sign-in is pending for "+credentialProvider)

	assert.Equal(t, []string{"tool-a"}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		t.Fatal("no notifications/tools/list_changed arrived on the session's GET stream")
	}
	rpc.requireSuccess(t, "tool-a", nil)
}

// A later token for the same user, as after a refresh, resyncs the same way.
func TestSignInResync_RefreshedToken(t *testing.T) {
	t.Parallel()
	f := newSignInResyncFixture(t)
	registered := f.rpc(t, "one")
	registered.open(t)
	require.Equal(t, []string{resyncSignInTool}, listedToolNames(t, registered.post(t, "tools/list", "", nil)))

	seedCredential(t, f.stor, credentialUser, credentialProvider, credentialToken)
	refreshed := registered
	refreshed.token = f.rpc(t, "two").token
	require.NotEqual(t, registered.token, refreshed.token)
	requireCalled(t, refreshed.call(t, resyncSignInTool, nil), "No sign-in is pending")
	assert.Equal(t, []string{"tool-a"}, listedToolNames(t, refreshed.post(t, "tools/list", "", nil)))
}

func TestSignInResync_AfterLapse(t *testing.T) {
	t.Parallel()
	f := newSignInResyncFixture(t)
	seedCredential(t, f.stor, credentialUser, credentialProvider, credentialToken)
	rpc := f.rpc(t, "one")
	rpc.open(t)
	require.Equal(t, []string{"tool-a"}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	f.removeCredential(t)
	response := rpc.call(t, "tool-a", nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	result := toolCredentialResult(t, response)
	assert.True(t, result.IsError, response.Body.String())
	assert.Contains(t, response.Body.String(), "not found")

	assert.Equal(t, []string{resyncSignInTool}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
}

// A sign-in call that is still pending neither resyncs nor sends list_changed.
// The credential is seeded after the call, so a resync could not have been
// caused by the credential itself.
func TestSignInResync_StillPendingDoesNotResync(t *testing.T) {
	t.Parallel()
	f := newSignInResyncFixture(t)
	rpc := f.rpc(t, "one")
	rpc.open(t)
	require.Equal(t, []string{resyncSignInTool}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))

	notified := f.listenForListChanged(t, rpc)
	response := rpc.call(t, resyncSignInTool, nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), "requires upstream authorization")

	seedCredential(t, f.stor, credentialUser, credentialProvider, credentialToken)
	assert.Equal(t, []string{resyncSignInTool}, listedToolNames(t, rpc.post(t, "tools/list", "", nil)))
	select {
	case <-notified:
		t.Fatal("a still-pending sign-in call must not send notifications/tools/list_changed")
	case <-time.After(300 * time.Millisecond):
	}
}

// listenForListChanged opens the session's GET stream and returns a channel
// that is closed when notifications/tools/list_changed arrives on it.
func (f *signInResyncFixture) listenForListChanged(t *testing.T, rpc credentialRPC) <-chan struct{} {
	t.Helper()
	// Registration schedules its own debounced list_changed; let it pass so the
	// stream only sees what the calls under test cause.
	time.Sleep(300 * time.Millisecond)
	ts := httptest.NewServer(f.handler)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		ts.CloseClientConnections()
		ts.Close()
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/mcp", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+rpc.token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", rpc.session)
	req.Header.Set("MCP-Protocol-Version", rpc.version)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	t.Cleanup(func() { _ = resp.Body.Close() })

	notified := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "notifications/tools/list_changed") {
				close(notified)
				return
			}
		}
	}()
	return notified
}
