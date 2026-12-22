// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/diagnostics"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

const (
	// Non-ephemeral loopback port range below Linux's default
	// ip_local_port_range (32768-60999) and macOS/Windows dynamic ports
	// (49152-65535), so parallel tests calling net.Listen(":0") or
	// httptest.NewServer cannot be assigned a port we just released.
	minTestPort = 10000
	maxTestPort = 32000
)

var (
	initTestPortOffset sync.Once
	nextTestPortOffset atomic.Uint32
)

func nextCandidatePort() int {
	initTestPortOffset.Do(func() {
		nextTestPortOffset.Store(rand.Uint32())
	})
	offset := nextTestPortOffset.Add(1) % uint32(maxTestPort-minTestPort)
	return minTestPort + int(offset)
}

// reservePort binds an unused TCP+UDP port on 127.0.0.1 outside the OS
// ephemeral port range and holds both sockets open until the returned release
// function is called (or the test ends). Both TCP and UDP are checked because
// networking.IsAvailable requires both to be free before diagnostics.Server
// honours a configured port.
//
// Tests that need a port to stay occupied (for example, an MCP port that
// diagnostics must not share) ignore the release function and let t.Cleanup
// close it. Tests that pass the port to startDiagnostics call release right
// before starting so nothing can claim the port during setup.
func reservePort(t *testing.T) (int, func()) {
	t.Helper()

	const maxAttempts = 64
	for range maxAttempts {
		port := nextCandidatePort()
		addr := fmt.Sprintf("127.0.0.1:%d", port)

		tcpLn, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		udpConn, err := net.ListenPacket("udp", addr)
		if err != nil {
			_ = tcpLn.Close()
			continue
		}

		var once sync.Once
		release := func() {
			once.Do(func() {
				_ = udpConn.Close()
				_ = tcpLn.Close()
			})
		}
		t.Cleanup(release)
		return port, release
	}

	require.FailNowf(t, "failed to reserve test port",
		"could not bind an unused loopback TCP+UDP port in [%d, %d) after %d attempts",
		minTestPort, maxTestPort, maxAttempts)
	return 0, nil
}

// newMetricsProvider builds a telemetry provider that exposes a Prometheus
// handler on the given port.
func newMetricsProvider(t *testing.T, port int) *telemetry.Provider {
	t.Helper()

	provider, err := telemetry.NewProvider(t.Context(), telemetry.Config{
		ServiceName:                 "vmcp-diagnostics-test",
		EnablePrometheusMetricsPath: true,
		PrometheusPort:              port,
	})
	require.NoError(t, err)
	require.NotNil(t, provider.PrometheusHandler(), "provider must expose a Prometheus handler")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, provider.Shutdown(ctx))
	})

	return provider
}

func stopDiagnosticsOnCleanup(t *testing.T, s *Server) {
	t.Helper()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, s.stopDiagnostics(ctx))
	})
}

// TestStartDiagnosticsNoTelemetryProvider covers the default case: with no
// telemetry configured there is nothing to serve and no listener is bound.
func TestStartDiagnosticsNoTelemetryProvider(t *testing.T) {
	t.Parallel()

	s := &Server{config: &Config{Host: "127.0.0.1"}}

	require.NoError(t, s.startDiagnostics())
	assert.Nil(t, s.diagnosticsServer)
}

// TestStartDiagnosticsUsesSeparatePort is the property this change exists for:
// when metrics are enabled they bind a listener distinct from the port serving
// MCP traffic, so access to them can be governed by port.
func TestStartDiagnosticsUsesSeparatePort(t *testing.T) {
	t.Parallel()

	// Keep the MCP port bound for the lifetime of the test so neither the
	// metrics port reservation nor diagnostics.Server's fallback can reuse it.
	mcpPort, _ := reservePort(t)
	metricsPort, releaseMetricsPort := reservePort(t)

	s := &Server{config: &Config{
		Host:              "127.0.0.1",
		Port:              mcpPort,
		TelemetryProvider: newMetricsProvider(t, metricsPort),
	}}

	releaseMetricsPort()
	require.NoError(t, s.startDiagnostics())
	stopDiagnosticsOnCleanup(t, s)

	require.NotNil(t, s.diagnosticsServer)
	require.NotZero(t, s.diagnosticsServer.Port())
	assert.NotEqual(t, mcpPort, s.diagnosticsServer.Port(),
		"metrics must not share the MCP port")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+s.diagnosticsServer.Addr()+diagnostics.MetricsPath, nil)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// TestStartDiagnosticsHonoursConfiguredPort covers the deployment case where a
// scraper needs a known port to target.
func TestStartDiagnosticsHonoursConfiguredPort(t *testing.T) {
	t.Parallel()

	mcpPort, _ := reservePort(t)
	metricsPort, releaseMetricsPort := reservePort(t)
	s := &Server{config: &Config{
		Host:              "127.0.0.1",
		Port:              mcpPort,
		TelemetryProvider: newMetricsProvider(t, metricsPort),
	}}

	releaseMetricsPort()
	require.NoError(t, s.startDiagnostics())
	stopDiagnosticsOnCleanup(t, s)

	require.NotNil(t, s.diagnosticsServer)
	assert.Equal(t, metricsPort, s.diagnosticsServer.Port())
}

// TestStartDiagnosticsDefaultsHost guards a Config assembled without Host: the
// listener must fall back to loopback rather than binding every interface.
func TestStartDiagnosticsDefaultsHost(t *testing.T) {
	t.Parallel()

	metricsPort, releaseMetricsPort := reservePort(t)
	s := &Server{config: &Config{
		TelemetryProvider: newMetricsProvider(t, metricsPort),
	}}

	releaseMetricsPort()
	require.NoError(t, s.startDiagnostics())
	stopDiagnosticsOnCleanup(t, s)

	require.NotNil(t, s.diagnosticsServer)
	assert.Contains(t, s.diagnosticsServer.Addr(), defaultDiagnosticsHost+":")
}

func TestStopDiagnosticsIsIdempotent(t *testing.T) {
	t.Parallel()

	metricsPort, releaseMetricsPort := reservePort(t)
	s := &Server{config: &Config{
		Host:              "127.0.0.1",
		TelemetryProvider: newMetricsProvider(t, metricsPort),
	}}

	releaseMetricsPort()
	require.NoError(t, s.startDiagnostics())
	stopDiagnosticsOnCleanup(t, s)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	require.NoError(t, s.stopDiagnostics(ctx))
	assert.Nil(t, s.diagnosticsServer)
	// Stop runs this again on a server that already shut down.
	require.NoError(t, s.stopDiagnostics(ctx))
}

// TestStartFailsBeforeMCPListenerWhenDiagnosticsFails is a regression test for a
// review finding on #6368: startDiagnostics used to run after the MCP listener was
// already serving in a background goroutine, so a diagnostics failure returned an
// error from Start while MCP traffic kept flowing and Ready() never closed --
// anything blocked on it would hang forever.
//
// Forces startDiagnostics to fail deterministically with a host that cannot be
// listened on, and asserts Start fails before anything MCP-related is touched: no
// listener is bound, and Ready() stays open (matching "the server never became
// ready", not "ready and now broken").
func TestStartFailsBeforeMCPListenerWhenDiagnosticsFails(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	metricsPort, releaseMetricsPort := reservePort(t)
	provider := newMetricsProvider(t, metricsPort)

	srv, err := Serve(ctx, &stubVMCP{}, &ServerConfig{
		// Cannot be resolved as a listen address, so diagnostics.Server.bind fails
		// all its retries quickly rather than needing a real occupied port, which
		// would be racy to arrange deterministically.
		Host:                 "invalid-host-that-cannot-be-resolved.invalid",
		SessionTTL:           defaultSessionTTL,
		SessionManagerConfig: testMinimalSessionManagerConfig(),
		BackendRegistry:      vmcp.NewImmutableRegistry([]vmcp.Backend{}),
		TelemetryProvider:    provider,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })

	releaseMetricsPort()
	err = srv.Start(ctx)
	require.Error(t, err)

	assert.Nil(t, srv.diagnosticsServer, "a failed diagnostics start must not leave a server reference behind")
	srv.listenerMu.RLock()
	listener := srv.listener
	srv.listenerMu.RUnlock()
	assert.Nil(t, listener, "the MCP listener must not be created when diagnostics fails first")

	select {
	case <-srv.Ready():
		t.Fatal("Ready() must not close when Start returns an error")
	default:
	}
}
