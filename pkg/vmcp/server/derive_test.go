// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	asrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp"
	aggmocks "github.com/stacklok/toolhive/pkg/vmcp/aggregator/mocks"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/health"
	vmcpmocks "github.com/stacklok/toolhive/pkg/vmcp/mocks"
	routermocks "github.com/stacklok/toolhive/pkg/vmcp/router/mocks"
)

// populatedLegacyConfig returns a server.Config with every field deriveServerConfig
// reads set to a distinctive non-zero value, so a dropped or wrong-source mapping
// surfaces in the assertions below. AuthzMiddleware is set too, to prove derivation
// retains it on the legacy Config (vestigial) while never projecting it.
func populatedLegacyConfig(t *testing.T) *Config {
	t.Helper()
	passthrough := func(h http.Handler) http.Handler { return h }
	return &Config{
		Name:                    "vmcp-name",
		Version:                 "9.9.9",
		GroupRef:                "grp",
		Host:                    "0.0.0.0",
		Port:                    7777,
		EndpointPath:            "/custom",
		SessionTTL:              17 * time.Minute,
		HeartbeatInterval:       5 * time.Second,
		AuthMiddleware:          passthrough,
		AuthzMiddleware:         passthrough,
		AuthInfoHandler:         http.NewServeMux(),
		ScopeAuthorization:      &vmcp.ScopeAuthorizationConfig{Tools: map[string]vmcp.OAuthScopeSet{"test": {"read"}}},
		ScopeChallenge:          &ScopeChallengeConfig{ResourceURL: "https://gateway.example/mcp"},
		PassthroughHeaders:      []string{"X-Tenant-Id"},
		Instructions:            &instructions.Config{Value: "policy"},
		AuthServer:              &asrunner.EmbeddedAuthServer{},
		TelemetryProvider:       &telemetry.Provider{},
		UsageMetricsMiddleware:  passthrough,
		AuditConfig:             &audit.Config{},
		AuditSubjectEnricher:    stubSubjectEnricher,
		AuditLogger:             testAuditLogger,
		AuditActorResolver:      stubActorResolver,
		AuditRefusalLimiter:     newTestRefusalLimiter(t),
		CallBinding:             testCallBinding(),
		StatusReportingInterval: 11 * time.Second,
		Watcher:                 stubWatcher{},
		StatusReporter:          stubServeReporter{},
		SessionStorage:          &vmcpconfig.SessionStorageConfig{},
	}
}

// stubSubjectEnricher is a non-nil audit.SubjectEnricher for the field-mapping
// tests; its output is never inspected here.
func stubSubjectEnricher(context.Context) map[string]string { return nil }

// stubActorResolver is a non-nil coreaudit.ActorResolver for the field-mapping
// tests; it is never called here.
func stubActorResolver(context.Context) (coreaudit.Actor, bool) { return coreaudit.Actor{}, false }

// newTestRefusalLimiter returns a refusal limiter for the field-mapping tests,
// closed when the test ends. It is never written to here.
func newTestRefusalLimiter(t *testing.T) *coreaudit.RefusalLimiter {
	t.Helper()
	limiter := coreaudit.NewRefusalLimiter(slog.New(slog.DiscardHandler), "test")
	t.Cleanup(func() { _ = limiter.Close() })
	return limiter
}

// testAuditLogger is a non-nil audit logger for the field-mapping tests; it is
// never written to here.
var testAuditLogger = slog.New(slog.DiscardHandler)

func TestDeriveServerConfigProjectsTransportFields(t *testing.T) {
	t.Parallel()

	cfg := populatedLegacyConfig(t)
	registry := vmcp.NewImmutableRegistry([]vmcp.Backend{})
	smCfg := testMinimalSessionManagerConfig()

	got := deriveServerConfig(cfg, registry, smCfg)

	// Scalars projected verbatim (cfg's values are all non-default, so cmp.Or returns them).
	assert.Equal(t, "vmcp-name", got.Name)
	assert.Equal(t, "9.9.9", got.Version)
	assert.Equal(t, "grp", got.GroupRef)
	assert.Equal(t, "0.0.0.0", got.Host)
	assert.Equal(t, 7777, got.Port)
	assert.Equal(t, "/custom", got.EndpointPath)
	assert.Equal(t, 17*time.Minute, got.SessionTTL)
	assert.Equal(t, 5*time.Second, got.HeartbeatInterval)
	assert.Equal(t, 11*time.Second, got.StatusReportingInterval)

	// Func/handler/pointer fields projected by reference.
	assert.NotNil(t, got.AuthMiddleware)
	assert.Same(t, cfg.AuthInfoHandler, got.AuthInfoHandler)
	assert.Same(t, cfg.ScopeAuthorization, got.ScopeAuthorization)
	assert.Same(t, cfg.ScopeChallenge, got.ScopeChallenge)
	assert.Equal(t, cfg.PassthroughHeaders, got.PassthroughHeaders)
	assert.Same(t, cfg.Instructions, got.Instructions)
	assert.Same(t, cfg.AuthServer, got.AuthServer)
	assert.Same(t, cfg.SessionStorage, got.SessionStorage)
	assert.Equal(t, cfg.Watcher, got.Watcher)
	assert.Equal(t, cfg.StatusReporter, got.StatusReporter)

	// Cross-cutting fields shared with the core (R3).
	assert.Same(t, cfg.TelemetryProvider, got.TelemetryProvider)
	assert.Same(t, cfg.AuditConfig, got.AuditConfig)
	assert.NotNil(t, got.AuditSubjectEnricher)
	assert.Same(t, cfg.AuditLogger, got.AuditLogger)
	assert.NotNil(t, got.AuditActorResolver)
	assert.Same(t, cfg.AuditRefusalLimiter, got.AuditRefusalLimiter)

	// Collaborators passed in (not on server.Config) — threaded through, not from cfg.
	assert.Same(t, registry, got.BackendRegistry)
	assert.Same(t, smCfg, got.SessionManagerConfig)
}

// deriveServerConfig no longer applies transport defaults — it is a pure projection now
// that defaulting is resolved once at the composition root. The WithDefaults
// resolver carries that behavior and is covered by TestWithDefaults (server_test.go).

func TestDeriveServerConfigPropagatesNilCrossCutting(t *testing.T) {
	t.Parallel()

	// A deliberately-disabled subsystem (nil provider/config) must stay nil —
	// derivation must not substitute a default or panic.
	got := deriveServerConfig(&Config{}, nil, nil)

	assert.Nil(t, got.TelemetryProvider)
	assert.Nil(t, got.AuditConfig)
	assert.Nil(t, got.AuditSubjectEnricher)
	assert.Nil(t, got.AuditLogger)
	assert.Nil(t, got.AuditActorResolver)
	assert.Nil(t, got.AuditRefusalLimiter)
	assert.Nil(t, got.BackendRegistry)
	assert.Nil(t, got.SessionManagerConfig)
}

// TestDeriveServerConfigMapsAllFields guards deriveServerConfig against silent drift:
// with every readable source field non-zero and every collaborator param non-nil, every
// ServerConfig field must be populated. deriveServerConfig is a pure pass-through (no
// defaulting), so this presence check covers every field uniformly — a dropped mapping
// surfaces as a zero field. The skip set (none today) is the escape hatch for any future
// semantically-zero-valid field — a bool/int that legitimately defaults to its zero value
// — since a presence check cannot distinguish "unset" from "validly zero".
func TestDeriveServerConfigMapsAllFields(t *testing.T) {
	t.Parallel()

	got := deriveServerConfig(
		populatedLegacyConfig(t),
		vmcp.NewImmutableRegistry([]vmcp.Backend{}),
		testMinimalSessionManagerConfig(),
	)

	assertAllFieldsPopulated(t, *got, "ServerConfig", nil)
}

func TestDeriveCoreConfigAssemblesCollaborators(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	cfg := &Config{
		Name:                 "core-name",
		ScopeAuthorization:   &vmcp.ScopeAuthorizationConfig{Tools: map[string]vmcp.OAuthScopeSet{"test": {"read"}}},
		TelemetryProvider:    &telemetry.Provider{},
		AuditConfig:          &audit.Config{},
		AuditSubjectEnricher: stubSubjectEnricher,
		AuditLogger:          testAuditLogger,
		AuditActorResolver:   stubActorResolver,
		HealthMonitorConfig:  &health.MonitorConfig{},
	}
	agg := aggmocks.NewMockAggregator(ctrl)
	rt := routermocks.NewMockRouter(ctrl)
	backendClient := vmcpmocks.NewMockBackendClient(ctrl)
	registry := vmcpmocks.NewMockBackendRegistry(ctrl)
	workflowDefs := map[string]*composer.WorkflowDefinition{"wf": {}}
	authzCfg := &authz.Config{}
	elicitation := vmcpmocks.NewMockElicitationRequester(ctrl)

	got := deriveCoreConfig(cfg, agg, rt, backendClient, registry, workflowDefs, authzCfg, elicitation)

	// Collaborators passed through by identity.
	assert.Same(t, agg, got.Aggregator)
	assert.Same(t, rt, got.Router)
	assert.Same(t, backendClient, got.BackendClient)
	assert.Same(t, registry, got.BackendRegistry)
	assert.Same(t, authzCfg, got.Authz)
	assert.Same(t, elicitation, got.Elicitation)
	assert.Same(t, cfg.HealthMonitorConfig, got.HealthMonitorConfig)
	assert.Same(t, cfg.ScopeAuthorization, got.ScopeAuthorization)
	assert.Equal(t, workflowDefs, got.WorkflowDefs)

	// ServerName uses the raw cfg.Name for authz parity (no transport default applied).
	assert.Equal(t, "core-name", got.ServerName)

	// Cross-cutting fields shared with the transport (R3).
	assert.Same(t, cfg.TelemetryProvider, got.TelemetryProvider)
	assert.Same(t, cfg.AuditConfig, got.AuditConfig)
	assert.NotNil(t, got.AuditSubjectEnricher)
	assert.Same(t, cfg.AuditLogger, got.AuditLogger)
	assert.NotNil(t, got.AuditActorResolver)
}

func TestDeriveCoreConfigCopiesConnectAnswerer(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	called := false
	cfg := &Config{ConnectAnswerer: func(context.Context, vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
		called = true
		return nil, nil
	}}

	got := deriveCoreConfig(
		cfg,
		aggmocks.NewMockAggregator(ctrl),
		routermocks.NewMockRouter(ctrl),
		vmcpmocks.NewMockBackendClient(ctrl),
		vmcpmocks.NewMockBackendRegistry(ctrl),
		nil, nil, nil,
	)

	if !assert.NotNil(t, got.ConnectAnswerer) {
		return
	}
	_, _ = got.ConnectAnswerer(context.Background(), vmcp.ConnectRequest{})
	assert.True(t, called)
}

func TestDeriveCoreConfigUsesRawServerNameAndNilDefaults(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	// Empty Name must NOT be defaulted (authz keys on the real VirtualMCPServer name),
	// and nil admission/health inputs must propagate as nil (allow-all / no filtering).
	got := deriveCoreConfig(
		&Config{},
		aggmocks.NewMockAggregator(ctrl),
		routermocks.NewMockRouter(ctrl),
		vmcpmocks.NewMockBackendClient(ctrl),
		vmcpmocks.NewMockBackendRegistry(ctrl),
		nil, // workflowDefs
		nil, // authzCfg
		nil, // elicitation
	)

	assert.Empty(t, got.ServerName)
	assert.Nil(t, got.Authz)
	assert.Nil(t, got.Elicitation)
	assert.Nil(t, got.HealthMonitorConfig)
	assert.Nil(t, got.WorkflowDefs)
}

// TestDeriveCoreConfigMapsAllFields guards deriveCoreConfig against silent drift: with
// every cross-cutting source field non-zero and every collaborator non-nil, every
// core.Config field must be populated. Like TestDeriveServerConfigMapsAllFields this is a
// pure presence check; the skip set is the escape hatch for any future semantically-zero-
// valid field (a bool/int that legitimately defaults to its zero value).
func TestDeriveCoreConfigMapsAllFields(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	cfg := &Config{
		Name:                 "core-name",
		ScopeAuthorization:   &vmcp.ScopeAuthorizationConfig{Tools: map[string]vmcp.OAuthScopeSet{"test": {"read"}}},
		TelemetryProvider:    &telemetry.Provider{},
		AuditConfig:          &audit.Config{},
		AuditSubjectEnricher: stubSubjectEnricher,
		AuditLogger:          testAuditLogger,
		AuditActorResolver:   stubActorResolver,
		HealthMonitorConfig:  &health.MonitorConfig{},
		ConnectAnswerer: func(context.Context, vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
			return nil, nil
		},
	}

	got := deriveCoreConfig(
		cfg,
		aggmocks.NewMockAggregator(ctrl),
		routermocks.NewMockRouter(ctrl),
		vmcpmocks.NewMockBackendClient(ctrl),
		vmcpmocks.NewMockBackendRegistry(ctrl),
		map[string]*composer.WorkflowDefinition{"wf": {}},
		&authz.Config{},
		vmcpmocks.NewMockElicitationRequester(ctrl),
	)

	assertAllFieldsPopulated(t, *got, "core.Config", nil)
}

// TestDeriveConfigsTreatInputAsReadOnly verifies neither helper mutates cfg. server.New
// applies its defaults by writing back onto cfg; the derivation helpers must not, so a
// caller's Config is unchanged after derivation (go-style: copy before mutating input).
func TestDeriveConfigsTreatInputAsReadOnly(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	authzFn := func(h http.Handler) http.Handler { return h }
	cfg := &Config{AuthzMiddleware: authzFn} // empty scalars: defaulting would mutate them.

	_ = deriveServerConfig(cfg, nil, nil)
	_ = deriveCoreConfig(
		cfg,
		aggmocks.NewMockAggregator(ctrl),
		routermocks.NewMockRouter(ctrl),
		vmcpmocks.NewMockBackendClient(ctrl),
		vmcpmocks.NewMockBackendRegistry(ctrl),
		nil, nil, nil,
	)

	// Transport defaults were NOT written back onto the caller's Config.
	assert.Empty(t, cfg.Name)
	assert.Empty(t, cfg.Version)
	assert.Empty(t, cfg.Host)
	assert.Empty(t, cfg.EndpointPath)
	assert.Zero(t, cfg.SessionTTL)
	// The vestigial AuthzMiddleware field is retained on the legacy Config (never cleared).
	assert.NotNil(t, cfg.AuthzMiddleware)
}

// assertAllFieldsPopulated asserts every field of the struct value v is non-zero,
// skipping any name in skip. typeName labels failures.
func assertAllFieldsPopulated(t *testing.T, v any, typeName string, skip map[string]struct{}) {
	t.Helper()
	rv := reflect.ValueOf(v)
	rt := rv.Type()
	for i := range rt.NumField() {
		name := rt.Field(i).Name
		if _, skipped := skip[name]; skipped {
			continue
		}
		assert.Falsef(t, rv.Field(i).IsZero(), "%s.%s was not populated by derivation", typeName, name)
	}
}

// testCallBinding is a call binding that lists one client. New refuses only a
// negative MaxCallDuration or an empty client ID, so it cannot fail here.
func testCallBinding() *callbinding.Binding {
	binding, _ := callbinding.New(callbinding.Config{Clients: []string{"c"}})
	return binding
}
