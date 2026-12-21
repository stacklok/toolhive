// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/identity"
	"github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	vmcpclient "github.com/stacklok/toolhive/pkg/vmcp/client"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	"github.com/stacklok/toolhive/pkg/vmcp/server"
)

const (
	providerB      = "provider-b"
	providerBToken = "user-upstream-b"
	// The sign-in tool is named <backend ID>_sign_in by the priority resolver,
	// and the backend's ID is its provider's name.
	signInToolName = credentialProvider + "_sign_in"
)

// credentialFixtureOpts selects the arrangement of a credentialFixture. Provider
// A is the backend whose user has not connected it unless connectedA is set.
type credentialFixtureOpts struct {
	// signIn lists a sign-in tool for each pending backend.
	signIn bool
	// connectedA seeds provider A's credential.
	connectedA bool
	// connectedB adds a second backend whose provider the user has connected.
	connectedB bool
	// uncached turns the server's capability cache off, so a change of
	// credentials shows in the next view.
	uncached bool
	// optimizer serves find_tool and call_tool over the session's tools.
	optimizer bool
	// fault makes provider A's credential read fail with this error.
	fault error
	// health turns health monitoring on and waits for a probe of backend A.
	health bool
	// prefixFormat names tools with the prefix conflict strategy and this
	// format, for example "{workload}.". It applies only with signIn.
	prefixFormat string
	// claims builds the token claims; nil means a delegated token.
	claims func() map[string]any
}

type credentialFixture struct {
	as      *runner.EmbeddedAuthServer
	stor    storage.UpstreamTokenStorage
	a, b    *credentialBackend
	handler http.Handler
	claims  func() map[string]any
}

func newCredentialFixture(t *testing.T, o credentialFixtureOpts) *credentialFixture {
	t.Helper()
	as, _ := newCredentialAuthServer(t, credentialIssuer, runner.WithUserKeyedUpstreamStorage())
	stor := as.IDPTokenStorage()
	f := &credentialFixture{as: as, stor: stor, a: newCredentialBackend(t, credentialProvider, "tool-a"),
		claims: delegatedClaims}
	if o.claims != nil {
		f.claims = o.claims
	}
	backends := []vmcp.Backend{f.a.backend}
	if o.connectedA {
		f.connectA(t)
	}
	if o.connectedB {
		seedCredential(t, stor, credentialUser, providerB, providerBToken)
		f.b = newCredentialBackend(t, providerB, "tool-b")
		backends = append(backends, f.b.backend)
	}

	readerStore := storage.UpstreamTokenStorage(stor)
	if o.fault != nil {
		readerStore = &credentialReadFault{UpstreamTokenStorage: stor, provider: credentialProvider, cause: o.fault}
	}
	reader := upstreamtoken.NewInProcessService(readerStore, as.UpstreamTokenRefresher())
	incoming := credentialIncoming(t, as, reader, credentialIssuer, credentialIssuer)
	strategy := strategies.NewUpstreamInjectStrategy(strategies.WithUserCredentialReader(reader))

	var view aggregator.Aggregator
	if o.signIn {
		outgoing := vmcpauth.NewDefaultOutgoingAuthRegistry()
		require.NoError(t, outgoing.RegisterStrategy(strategy.Name(), strategy))
		client, err := vmcpclient.NewHTTPBackendClient(outgoing)
		require.NoError(t, err)
		names := make([]string, 0, len(backends))
		for _, b := range backends {
			names = append(names, b.Name)
		}
		var resolver aggregator.ConflictResolver
		var aggConfig *config.AggregationConfig
		if o.prefixFormat != "" {
			resolver = aggregator.NewPrefixConflictResolver(o.prefixFormat)
			aggConfig = &config.AggregationConfig{
				ConflictResolution:       vmcp.ConflictStrategyPrefix,
				ConflictResolutionConfig: &config.ConflictResolutionConfig{PrefixFormat: o.prefixFormat},
			}
		} else {
			priority, err := aggregator.NewPriorityConflictResolver(names)
			require.NoError(t, err)
			resolver = priority
		}
		view = aggregator.NewDefaultAggregator(client, resolver, aggConfig, nil, aggregator.WithSignInTools(nil))
	}
	mutate := func(cfg *server.Config) {
		if o.uncached {
			server.DisableCapabilityCache(cfg)
		}
		if o.optimizer {
			newOptimizerConfig(t)(cfg)
		}
		if o.health {
			cfg.HealthMonitorConfig = &health.MonitorConfig{
				CheckInterval: 50 * time.Millisecond, UnhealthyThreshold: 1, Timeout: 2 * time.Second,
			}
		}
	}
	srv, handler := newCredentialServerConfigured(t, mutate, incoming, strategy, view, backends...)
	f.handler = handler
	if o.health {
		// Backend A answers its credential-less probes with 401. Wait until the
		// monitor has published a status for every backend, so a health result
		// exists before the session opens.
		for _, backend := range backends {
			require.Eventually(t, func() bool {
				status, err := srv.GetBackendHealthStatus(backend.ID)
				return err == nil && status != vmcp.BackendUnknown
			}, 5*time.Second, 20*time.Millisecond, "no health status for %s", backend.ID)
		}
	}
	return f
}

// rpc returns a client with a token of its own: two calls give two tokens for
// the same user.
func (f *credentialFixture) rpc(t *testing.T, version string) credentialRPC {
	t.Helper()
	claims := f.claims()
	claims["nonce"] = fmt.Sprint(credentialRequestID.Add(1))
	return credentialRPC{handler: f.handler, token: signCredentialToken(t, f.as, credentialIssuer, claims),
		version: version}
}

func (f *credentialFixture) connectA(t *testing.T) {
	t.Helper()
	seedCredential(t, f.stor, credentialUser, credentialProvider, credentialToken)
}

func (f *credentialFixture) removeCredential(t *testing.T) {
	t.Helper()
	ctx := identity.WithCanonicalUser(t.Context(), credentialUser)
	require.NoError(t, f.stor.DeleteUpstreamTokensForProvider(ctx, "", credentialProvider))
}

// credentialedHeaders returns the Authorization headers of the requests that
// carry one. A health probe carries none.
func credentialedHeaders(b *credentialBackend) [][]string {
	var credentialed [][]string
	for _, values := range b.headers() {
		if len(values) > 0 {
			credentialed = append(credentialed, values)
		}
	}
	return credentialed
}

// listChangedStream reads a session's GET stream and queues the
// notifications/tools/list_changed that arrive on it.
type listChangedStream struct{ notified chan struct{} }

// listenForListChanged opens the GET stream of rpc's Legacy session and
// consumes the list_changed that registering the session schedules.
//
// Registration makes go-sdk broadcast a list_changed about 10ms later to every
// session connected at that moment. Attaching straight after open means the
// broadcast usually lands on the stream; if it does not, nothing is coming, so
// the bounded wait for it is the only time the helper waits for a notification
// that may never arrive. After it returns the stream holds only what the
// caller's later requests cause.
func listenForListChanged(t *testing.T, f *credentialFixture, rpc credentialRPC) *listChangedStream {
	t.Helper()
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

	stream := &listChangedStream{notified: make(chan struct{}, 16)}
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "notifications/tools/list_changed") {
				stream.notified <- struct{}{}
			}
		}
	}()
	select {
	case <-stream.notified:
	case <-time.After(time.Second):
	}
	return stream
}

// drain discards the notifications queued so far, so a late one (such as the
// registration broadcast) cannot satisfy a later next.
func (s *listChangedStream) drain() {
	for {
		select {
		case <-s.notified:
		default:
			return
		}
	}
}

// next waits for the next notification on the stream.
func (s *listChangedStream) next(t *testing.T) {
	t.Helper()
	select {
	case <-s.notified:
	case <-time.After(5 * time.Second):
		t.Fatal("no notifications/tools/list_changed arrived on the session's GET stream")
	}
}
