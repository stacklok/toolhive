// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/obo"
	authserverconfig "github.com/stacklok/toolhive/pkg/authserver"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/groups"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/vmcp"
	aggregatormocks "github.com/stacklok/toolhive/pkg/vmcp/aggregator/mocks"
	vmcpauth "github.com/stacklok/toolhive/pkg/vmcp/auth"
	"github.com/stacklok/toolhive/pkg/vmcp/auth/strategies"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	clientmocks "github.com/stacklok/toolhive/pkg/vmcp/client/mocks"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
	"github.com/stacklok/toolhive/pkg/vmcp/discovery"
	discoverymocks "github.com/stacklok/toolhive/pkg/vmcp/discovery/mocks"
	vmcpmocks "github.com/stacklok/toolhive/pkg/vmcp/mocks"
	vmcpsession "github.com/stacklok/toolhive/pkg/vmcp/session"
)

// revisionReportingClient is a BackendClient that also satisfies
// vmcp.RevisionReporter, so sessionFactoryOptions takes the revision-lookup
// branch. Only the two methods the branch touches need real behaviour.
type revisionReportingClient struct {
	vmcp.BackendClient
}

func (*revisionReportingClient) CachedRevision(string) (mcpparser.Revision, bool) {
	return mcpparser.RevisionLegacy, false
}

func TestSessionFactoryOptions(t *testing.T) {
	t.Parallel()

	withBackendInit := &config.Config{Operational: &config.OperationalConfig{
		Timeouts: &config.TimeoutConfig{
			Default:     config.Duration(90 * time.Second),
			BackendInit: config.Duration(5 * time.Second),
		},
	}}

	tests := []struct {
		name          string
		cfg           *config.Config
		backendClient vmcp.BackendClient
		// The option set is opaque (a slice of funcs), so assert on its size:
		// the request-timeout resolver is always present, and each of the other
		// branches adds exactly one more when taken.
		// TestSessionFactoryOptions_SessionInitBoundsSessionCreation checks the
		// sessionInit branch by its effect rather than by count.
		wantOptions int
	}{
		{
			name:          "resolver only",
			cfg:           &config.Config{},
			backendClient: nil,
			wantOptions:   1,
		},
		{
			name:          "revision reporter adds a lookup",
			cfg:           &config.Config{},
			backendClient: &revisionReportingClient{},
			wantOptions:   2,
		},
		{
			name:          "backendInit adds a cap",
			cfg:           withBackendInit,
			backendClient: nil,
			wantOptions:   2,
		},
		{
			name:          "both timeout branches taken",
			cfg:           withBackendInit,
			backendClient: &revisionReportingClient{},
			wantOptions:   3,
		},
		{
			name: "sessionInit adds a deadline",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{SessionInit: config.Duration(10 * time.Second)},
			}},
			backendClient: nil,
			wantOptions:   2,
		},
		{
			name: "negative sessionInit adds nothing",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{SessionInit: config.Duration(-time.Second)},
			}},
			backendClient: nil,
			wantOptions:   1,
		},
		{
			name: "list_changed exclusion adds a filter",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				ListChanged: &config.ListChangedConfig{DisabledWorkloads: []string{"grafana"}},
			}},
			backendClient: nil,
			wantOptions:   2,
		},
		{
			name: "every branch taken",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					BackendInit: config.Duration(5 * time.Second),
					SessionInit: config.Duration(10 * time.Second),
				},
				ListChanged: &config.ListChangedConfig{DisabledWorkloads: []string{"grafana"}},
			}},
			backendClient: &revisionReportingClient{},
			wantOptions:   5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Len(t, sessionFactoryOptions(tt.cfg, tt.backendClient), tt.wantOptions)
		})
	}
}

func TestBackendInitTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *config.Config
		want time.Duration
	}{
		{
			name: "nil config leaves the factory default",
			cfg:  nil,
			want: 0,
		},
		{
			name: "missing operational config leaves the factory default",
			cfg:  &config.Config{},
			want: 0,
		},
		{
			name: "unset backendInit leaves the factory default",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{Default: config.Duration(90 * time.Second)},
			}},
			want: 0,
		},
		{
			name: "configured backendInit is returned",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					Default:     config.Duration(90 * time.Second),
					BackendInit: config.Duration(5 * time.Second),
				},
			}},
			want: 5 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, backendInitTimeout(tt.cfg))
		})
	}
}

func TestSessionInitTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *config.Config
		want time.Duration
	}{
		{
			name: "nil config means no session deadline",
			cfg:  nil,
			want: 0,
		},
		{
			name: "missing operational config means no session deadline",
			cfg:  &config.Config{},
			want: 0,
		},
		{
			name: "missing timeouts config means no session deadline",
			cfg:  &config.Config{Operational: &config.OperationalConfig{}},
			want: 0,
		},
		{
			name: "unset sessionInit means no session deadline",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					Default:     config.Duration(90 * time.Second),
					BackendInit: config.Duration(5 * time.Second),
				},
			}},
			want: 0,
		},
		{
			name: "configured sessionInit is returned",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					Default:     config.Duration(90 * time.Second),
					SessionInit: config.Duration(20 * time.Second),
				},
			}},
			want: 20 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, sessionInitTimeout(tt.cfg))
		})
	}
}

// TestSessionFactoryOptions_SessionInitBoundsSessionCreation checks the
// sessionInit branch of sessionFactoryOptions by its effect on a real session
// factory, which an option count cannot show: against a backend that stalls
// the handshake, a configured sessionInit ends session creation well before
// the per-backend backendInit allowance, while an unset or negative one leaves
// backendInit as the only bound.
func TestSessionFactoryOptions_SessionInitBoundsSessionCreation(t *testing.T) {
	t.Parallel()

	const (
		shortSessionInit = 200 * time.Millisecond
		longBackendInit  = 10 * time.Second
		shortBackendInit = 300 * time.Millisecond
	)

	tests := []struct {
		name        string
		backendInit time.Duration
		sessionInit time.Duration
		// Exactly one bound is checked: an upper bound where sessionInit must
		// cut init short, a lower bound where backendInit alone must run out.
		wantBelow   time.Duration
		wantAtLeast time.Duration
	}{
		{
			name:        "configured sessionInit ends init before backendInit",
			backendInit: longBackendInit,
			sessionInit: shortSessionInit,
			wantBelow:   longBackendInit / 2,
		},
		{
			name:        "unset sessionInit leaves backendInit as the only bound",
			backendInit: shortBackendInit,
			wantAtLeast: shortBackendInit,
		},
		{
			name:        "negative sessionInit leaves backendInit as the only bound",
			backendInit: shortBackendInit,
			sessionInit: -time.Second,
			wantAtLeast: shortBackendInit,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					Default:     config.Duration(30 * time.Second),
					BackendInit: config.Duration(tt.backendInit),
					SessionInit: config.Duration(tt.sessionInit),
				},
			}}
			factory := vmcpsession.NewSessionFactory(newUnauthenticatedRegistry(t), sessionFactoryOptions(cfg, nil)...)
			backend := &vmcp.Backend{
				ID:            "stalled",
				Name:          "stalled",
				BaseURL:       startStallingBackend(t),
				TransportType: "streamable-http",
			}

			start := time.Now()
			sess, err := factory.MakeSessionWithID(t.Context(), uuid.New().String(), nil, []*vmcp.Backend{backend}, nil)
			elapsed := time.Since(start)
			require.NoError(t, err, "a stalled backend is a partial result, not an error")
			require.NotNil(t, sess)
			t.Cleanup(func() { _ = sess.Close() })

			assert.Empty(t, sess.BackendSessions(), "the stalled backend must not be held by the session")
			if tt.wantBelow > 0 {
				assert.Less(t, elapsed, tt.wantBelow)
			}
			if tt.wantAtLeast > 0 {
				assert.GreaterOrEqual(t, elapsed, tt.wantAtLeast)
			}
		})
	}
}

// startStallingBackend starts an HTTP server that never answers a JSON-RPC
// request, holding it until the client gives up or the test ends, and returns
// its MCP URL. Notifications (messages without an id) are accepted at once:
// when a call's ctx ends, go-sdk's Client.Connect sends notifications/cancelled
// and then closes the session, and that close waits up to 5s for the
// notification to be delivered. A backend that also stalls notifications
// would add those 5s to every case here and mask the bound under test.
func startStallingBackend(t *testing.T) string {
	t.Helper()
	stop := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err == nil && len(msg.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	// Cleanups run last-in first-out: release held handlers before Close
	// waits for them.
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(stop) })
	return ts.URL + "/mcp"
}

// newUnauthenticatedRegistry returns an outgoing auth registry with only the
// no-op strategy, which backends without an auth config resolve to.
func newUnauthenticatedRegistry(t *testing.T) vmcpauth.OutgoingAuthRegistry {
	t.Helper()
	reg := vmcpauth.NewDefaultOutgoingAuthRegistry()
	require.NoError(t, reg.RegisterStrategy(authtypes.StrategyTypeUnauthenticated, strategies.NewUnauthenticatedStrategy()))
	return reg
}

func TestListChangedFilter(t *testing.T) {
	t.Parallel()

	enabled, disabled := true, false

	tests := []struct {
		name      string
		cfg       *config.Config
		wantNil   bool
		wantAllow map[string]bool
	}{
		{name: "nil config keeps the factory default", cfg: nil, wantNil: true},
		{name: "no operational config keeps the default", cfg: &config.Config{}, wantNil: true},
		{
			name:    "no listChanged block keeps the default",
			cfg:     &config.Config{Operational: &config.OperationalConfig{}},
			wantNil: true,
		},
		{
			name: "enabled true with no exclusions keeps the default",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				ListChanged: &config.ListChangedConfig{Enabled: &enabled},
			}},
			wantNil: true,
		},
		{
			name: "enabled false excludes every backend",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				ListChanged: &config.ListChangedConfig{Enabled: &disabled},
			}},
			wantAllow: map[string]bool{"anything": false},
		},
		{
			name: "disabledWorkloads excludes only those named",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				ListChanged: &config.ListChangedConfig{DisabledWorkloads: []string{"grafana"}},
			}},
			wantAllow: map[string]bool{"grafana": false, "github": true},
		},
		{
			name: "enabled false wins over an exclusion list",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				ListChanged: &config.ListChangedConfig{
					Enabled:           &disabled,
					DisabledWorkloads: []string{"grafana"},
				},
			}},
			wantAllow: map[string]bool{"grafana": false, "github": false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			filter := listChangedFilter(tt.cfg)
			if tt.wantNil {
				assert.Nil(t, filter)
				return
			}
			require.NotNil(t, filter)
			for id, want := range tt.wantAllow {
				assert.Equal(t, want, filter(id), "workload %q", id)
			}
		})
	}
}

func TestBackendRequestTimeoutResolver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		cfg        *config.Config
		workloadID string
		want       time.Duration
	}{
		{
			name:       "missing operational config uses default",
			cfg:        &config.Config{},
			workloadID: "elastic",
			want:       30 * time.Second,
		},
		{
			name: "configured default applies to unmatched workload",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{Default: config.Duration(90 * time.Second)},
			}},
			workloadID: "other",
			want:       90 * time.Second,
		},
		{
			name: "per workload timeout overrides configured default",
			cfg: &config.Config{Operational: &config.OperationalConfig{
				Timeouts: &config.TimeoutConfig{
					Default: config.Duration(90 * time.Second),
					PerWorkload: map[string]config.Duration{
						"elastic": config.Duration(240 * time.Second),
					},
				},
			}},
			workloadID: "elastic",
			want:       240 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, backendRequestTimeoutResolver(tt.cfg)(tt.workloadID))
		})
	}
}

// TestLoadAndValidateConfig covers all config-loading paths.
func TestLoadAndValidateConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		content     string
		wantErr     bool
		errContains string
	}{
		{
			name:    "valid config",
			content: validConfigYAML,
			wantErr: false,
		},
		{
			name:        "non-existent file",
			content:     "", // file will not be created
			wantErr:     true,
			errContains: "configuration loading failed",
		},
		{
			name:        "malformed YAML",
			content:     ":::invalid yaml:::",
			wantErr:     true,
			errContains: "configuration loading failed",
		},
		{
			name: "fails semantic validation — missing groupRef",
			content: `
name: test-vmcp
incomingAuth:
  type: anonymous
outgoingAuth:
  source: inline
aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"
`,
			wantErr:     true,
			errContains: "group reference is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "vmcp.yaml")
			if tc.content != "" {
				require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
			}

			cfg, err := loadAndValidateConfig(ServeConfig{ConfigPath: path})
			if tc.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.errContains)
				require.Nil(t, cfg)
			} else {
				require.NoError(t, err)
				require.NotNil(t, cfg)
				assert.Equal(t, "test-group", cfg.Group)
			}
		})
	}
}

// TestLoadAuthServerConfig covers all auth-server-config side-loading paths.
// (Additional cases live in auth_server_config_test.go, moved from cmd/vmcp/app.)
func TestLoadAuthServerConfig_NestedDir(t *testing.T) {
	t.Parallel()

	// Config lives in a subdirectory; sibling authserver-config.yaml must be found correctly.
	dir := t.TempDir()
	subdir := filepath.Join(dir, "sub", "dir")
	require.NoError(t, os.MkdirAll(subdir, 0o750))
	configPath := filepath.Join(subdir, "vmcp-config.yaml")

	want := &authserverconfig.RunConfig{
		Issuer:        "https://nested.example.com",
		SchemaVersion: "1",
	}
	data, err := yaml.Marshal(want)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(subdir, "authserver-config.yaml"), data, 0o600))

	rc, err := loadAuthServerConfig(configPath)
	require.NoError(t, err)
	require.NotNil(t, rc)
	assert.Equal(t, "https://nested.example.com", rc.Issuer)
}

// TestDiscoverBackends_StaticMode exercises the static-backend path without
// needing a live Kubernetes API.
func TestDiscoverBackends_StaticMode(t *testing.T) {
	t.Parallel()

	// Build a minimal config with one static backend.
	dir := t.TempDir()
	path := filepath.Join(dir, "vmcp.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
name: test-vmcp
groupRef: test-group

incomingAuth:
  type: anonymous

outgoingAuth:
  source: inline
  default:
    type: unauthenticated

aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"

backends:
  - name: backend-one
    url: http://127.0.0.1:9001/sse
    transport: sse
`), 0o600))

	cfg, err := loadAndValidateConfig(ServeConfig{ConfigPath: path})
	require.NoError(t, err)
	require.Len(t, cfg.Backends, 1)

	backends, unregistered, client, registry, closer, err := discoverBackends(t.Context(), cfg)
	require.NoError(t, err)
	assert.Nil(t, closer, "no audit block, no audit log to release")
	assert.NotNil(t, client)
	assert.NotNil(t, registry)
	// Static mode: one backend discovered, and every configured backend is registered.
	assert.Len(t, backends, 1)
	assert.Empty(t, unregistered)
}

// redirectStdout replaces os.Stdout with a pipe until the returned function is
// called, or the test ends. The function restores os.Stdout, closes both ends of
// the pipe and returns what was written to it. Code that holds the original
// os.Stdout keeps writing to the real one, and code that read os.Stdout while it
// was redirected keeps writing to the pipe until the function is called.
func redirectStdout(t *testing.T) func() string {
	t.Helper()

	original := os.Stdout
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = writer

	var once sync.Once
	var captured string
	finish := func() string {
		once.Do(func() {
			os.Stdout = original
			assert.NoError(t, writer.Close())
			data, readErr := io.ReadAll(reader)
			assert.NoError(t, readErr)
			assert.NoError(t, reader.Close())
			captured = string(data)
		})
		return captured
	}
	t.Cleanup(func() { _ = finish() })
	return finish
}

// TestDiscoverBackends_OBOAuditFollowsTheAuditBlock verifies the outgoing
// authentication discoverBackends builds writes the OBO audit event as the vMCP
// audit configuration says: not without an audit block, and otherwise to the
// audit log file it names, or to stdout, unless its event filter excludes the
// event. The event goes to stdout when no file is named, which the test
// redirects, so it does not run in parallel.
//
//nolint:paralleltest // Redirects os.Stdout.
func TestDiscoverBackends_OBOAuditFollowsTheAuditBlock(t *testing.T) {
	const (
		objectID = "00000000-0000-0000-0000-0000000000e5"
		tenantID = "0a1b2c3d-0000-4000-8000-0123456789ab"
	)

	tests := []struct {
		name       string
		audit      func(logFile string) *audit.Config
		wantStdout bool
		wantFile   bool
	}{
		{name: "no audit block", audit: func(string) *audit.Config { return nil }},
		{name: "audit block without a log file", audit: func(string) *audit.Config { return &audit.Config{} }, wantStdout: true},
		{
			name:     "audit block with a log file",
			audit:    func(f string) *audit.Config { return &audit.Config{LogFile: f} },
			wantFile: true,
		},
		{
			name: "event type excluded",
			audit: func(f string) *audit.Config {
				return &audit.Config{LogFile: f, ExcludeEventTypes: []string{obo.AuditEventType}}
			},
		},
	}

	//nolint:paralleltest // The subtests redirect os.Stdout.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"interaction_required"}`))
			}))
			t.Cleanup(entra.Close)

			logFile := filepath.Join(t.TempDir(), "audit.log")
			cfg := &config.Config{
				Name:     "test-vmcp",
				Audit:    tt.audit(logFile),
				Backends: []config.StaticBackendConfig{{Name: "backend-one", URL: "http://127.0.0.1:9001/sse", Transport: "sse"}},
			}

			// The OBO strategy builds its audit logger over os.Stdout when the
			// registry is created, so redirect it around discoverBackends.
			stdout := redirectStdout(t)
			_, _, _, registry, closer, err := discoverBackends(t.Context(), cfg)
			require.NoError(t, err)
			assert.Equal(t, tt.wantFile, closer != nil, "the caller gets a closer for the audit log file it must release")
			if closer != nil {
				t.Cleanup(func() { require.NoError(t, closer.Close()) })
			}

			strategy, err := registry.GetStrategy(authtypes.StrategyTypeOBO)
			require.NoError(t, err)
			identity := &auth.Identity{
				PrincipalInfo: auth.PrincipalInfo{Subject: "user-1", Claims: map[string]any{"oid": objectID, "tid": tenantID}},
				Token:         "user-token",
			}
			req, err := http.NewRequestWithContext(auth.WithIdentity(t.Context(), identity),
				http.MethodGet, "http://backend.example/mcp", nil)
			require.NoError(t, err)

			authErr := strategy.Authenticate(req.Context(), req, &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeOBO,
				OBO: &authtypes.OBOConfig{
					TokenURL:     entra.URL + "/tenant/oauth2/v2.0/token",
					ClientID:     "client-id",
					ClientSecret: "client-secret",
					Scopes:       []string{"api://backend/.default"},
				},
			})
			require.Error(t, authErr)

			out := stdout()
			if tt.wantStdout {
				assert.Contains(t, out, obo.AuditEventType)
				assert.Contains(t, out, objectID)
				assert.Contains(t, out, `"issuer":"`+entra.URL+"/"+tenantID+`/v2.0"`)
			} else {
				assert.Empty(t, out)
			}

			data, readErr := os.ReadFile(logFile)
			if tt.wantFile {
				require.NoError(t, readErr)
				assert.Contains(t, string(data), obo.AuditEventType)
				assert.Contains(t, string(data), objectID)
				assert.Contains(t, string(data), `"issuer":"`+entra.URL+"/"+tenantID+`/v2.0"`)
			} else {
				assert.ErrorIs(t, readErr, os.ErrNotExist, "no event reaches a log file it is not written to")
			}
		})
	}
}

// TestDiscoverBackendsUsing_ReleasesTheOBOAuditLogOnFailure verifies that a
// failing discovery releases the audit log file the OBO audit event is written
// to, and that a successful one hands it to the caller.
func TestDiscoverBackendsUsing_ReleasesTheOBOAuditLogOnFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		discoverOK bool
	}{
		{name: "discovery fails"},
		{name: "discovery succeeds", discoverOK: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			logFile := filepath.Join(t.TempDir(), "audit.log")
			cfg := &config.Config{Audit: &audit.Config{LogFile: logFile}}
			var sawEnabled bool
			discover := func(
				_ context.Context, _ *config.Config, logger *slog.Logger, enabled bool,
			) ([]vmcp.Backend, []string, vmcp.BackendClient, vmcpauth.OutgoingAuthRegistry, error) {
				sawEnabled = enabled && logger != nil
				require.NoError(t, audit.ReopenLogFile(logFile), "the log file is open while discovery runs")
				if !tt.discoverOK {
					return nil, nil, nil, nil, errors.New("discovery failed")
				}
				return nil, nil, nil, nil, nil
			}

			_, _, _, _, closer, err := discoverBackendsUsing(t.Context(), cfg, discover)

			assert.True(t, sawEnabled, "discovery gets the audit logger and its setting")
			if tt.discoverOK {
				require.NoError(t, err)
				require.NotNil(t, closer)
				require.NoError(t, audit.ReopenLogFile(logFile), "the caller holds the log file")
				require.NoError(t, closer.Close())
			} else {
				require.Error(t, err)
				assert.Nil(t, closer)
			}
			assert.ErrorIs(t, audit.ReopenLogFile(logFile), audit.ErrLogFileNotOpen, "the log file is released")
		})
	}
}

// TestDiscoverBackends_InvalidAuditConfigOpensNoFile verifies an invalid audit
// configuration fails before the audit log file is created.
func TestDiscoverBackends_InvalidAuditConfigOpensNoFile(t *testing.T) {
	t.Parallel()

	logFile := filepath.Join(t.TempDir(), "audit.log")
	cfg := &config.Config{Audit: &audit.Config{LogFile: logFile, EventTypes: []string{"not_an_event_type"}}}

	_, _, _, _, closer, err := discoverBackends(t.Context(), cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "not_an_event_type")
	assert.Nil(t, closer)
	_, statErr := os.Stat(logFile)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "no audit log file is created")
}

// TestUnregisteredMembers covers the group members dynamic discovery left out
// (no URL, conversion failed), which Serve reserves in the registry so a
// composite step naming one is never resolved to another backend's tool.
func TestUnregisteredMembers(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	members := discoverymocks.NewMockDiscoverer(ctrl)
	members.EXPECT().ListWorkloadsInGroup(gomock.Any(), "g").Return([]discovery.TypedWorkload{
		{Name: "notes"}, {Name: "stripe"},
	}, nil)

	got, err := unregisteredMembers(t.Context(), members, "g", []vmcp.Backend{{ID: "notes"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"stripe"}, got)

	failing := discoverymocks.NewMockDiscoverer(ctrl)
	failing.EXPECT().ListWorkloadsInGroup(gomock.Any(), "g").Return(nil, errors.New("boom"))
	_, err = unregisteredMembers(t.Context(), failing, "g", nil)
	require.ErrorContains(t, err, "boom")
}

// TestRunDiscovery_KubernetesGroupNotFound exercises the Kubernetes-specific branch
// in runDiscovery where ErrGroupNotFound is treated as a non-fatal condition.
// vMCP should start with zero backends and return nil error so it can begin
// serving before the MCPGroup CRD is created by the operator.
func TestRunDiscovery_KubernetesGroupNotFound(t *testing.T) {
	// Cannot run in parallel: t.Setenv modifies the process environment.
	t.Setenv("TOOLHIVE_RUNTIME", "kubernetes")

	ctrl := gomock.NewController(t)
	discoverer := aggregatormocks.NewMockBackendDiscoverer(ctrl)
	backendClient := vmcpmocks.NewMockBackendClient(ctrl)
	registry := clientmocks.NewMockOutgoingAuthRegistry(ctrl)

	const groupRef = "test-group"
	discoverer.EXPECT().
		Discover(gomock.Any(), groupRef).
		Return(nil, fmt.Errorf("wrapped: %w", groups.ErrGroupNotFound))

	backends, gotClient, gotRegistry, err := runDiscovery(t.Context(), groupRef, discoverer, backendClient, registry)

	require.NoError(t, err)
	assert.NotNil(t, backends)
	assert.Empty(t, backends)
	assert.Same(t, backendClient, gotClient)
	assert.Same(t, registry, gotRegistry)
}

// TestGenerateQuickModeConfig covers the generateQuickModeConfig helper.
func TestGenerateQuickModeConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		groupRef    string
		wantErr     bool
		errContains string
	}{
		{
			name:     "valid group sets groupRef and inline source",
			groupRef: "default",
		},
		{
			name:     "group name with hyphens",
			groupRef: "my-group",
		},
		{
			name:        "empty groupRef returns error",
			groupRef:    "",
			wantErr:     true,
			errContains: "--group must not be empty",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg, err := generateQuickModeConfig(tc.groupRef)
			if tc.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.errContains)
				require.Nil(t, cfg)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, cfg)
			require.Equal(t, tc.groupRef, cfg.Group)
			require.NotNil(t, cfg.OutgoingAuth)
			require.Equal(t, "inline", cfg.OutgoingAuth.Source)
			require.NotNil(t, cfg.IncomingAuth)
			require.Equal(t, "anonymous", cfg.IncomingAuth.Type)
			// Verify the generated config passes the real validator.
			require.NoError(t, config.NewValidator().Validate(cfg))
		})
	}
}

// TestServe_NeitherConfigNorGroup verifies that Serve returns an error when
// both --config and --group are absent.
func TestServe_NeitherConfigNorGroup(t *testing.T) {
	t.Parallel()

	err := Serve(t.Context(), ServeConfig{})
	require.Error(t, err)
	require.ErrorContains(t, err, "--config or --group")
}

// TestValidateQuickModeHost exercises ServeConfig.validateQuickModeHost directly
// so the test never starts the HTTP server and cannot hang.
func TestValidateQuickModeHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		configPath  string
		groupRef    string
		host        string
		wantErr     bool
		errContains string
	}{
		// Quick mode (no --config): loopback-only
		{name: "quick mode: loopback IPv4 allowed", groupRef: "my-group", host: "127.0.0.1"},
		{name: "quick mode: loopback IPv6 allowed", groupRef: "my-group", host: "::1"},
		{name: "quick mode: localhost allowed", groupRef: "my-group", host: "localhost"},
		{name: "quick mode: empty host treated as loopback", groupRef: "my-group", host: ""},
		{name: "quick mode: all-interfaces rejected", groupRef: "my-group", host: "0.0.0.0", wantErr: true, errContains: "quick mode"},
		{name: "quick mode: LAN IP rejected", groupRef: "my-group", host: "192.168.1.10", wantErr: true, errContains: "quick mode"},
		{name: "quick mode: non-IP hostname rejected", groupRef: "my-group", host: "not-an-ip", wantErr: true, errContains: "quick mode"},
		// Config-file mode: host check does not apply
		{name: "config mode: non-loopback allowed", configPath: "/some/config.yaml", host: "0.0.0.0"},
		// Both flags set: ConfigPath takes precedence, host check skipped
		{name: "both flags: non-loopback allowed", configPath: "/some/config.yaml", groupRef: "my-group", host: "0.0.0.0"},
		// Neither flag: check is a no-op
		{name: "neither flag: no-op", host: "0.0.0.0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ServeConfig{ConfigPath: tc.configPath, GroupRef: tc.groupRef, Host: tc.host}.validateQuickModeHost()
			if tc.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.errContains)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestAuthServerListenerHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "empty host defaults to loopback", host: "", want: "127.0.0.1"},
		{name: "configured host is preserved", host: "0.0.0.0", want: "0.0.0.0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, authServerListenerHost(tc.host))
		})
	}
}

func TestValidateAuthServerListenerPorts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		port         int
		telemetryCfg *telemetry.Config
		authServerRC *authserverconfig.RunConfig
		wantErr      bool
		errContains  string
	}{
		{name: "nil auth config", port: authserverrunner.TLSListenerPort},
		{
			name:         "TLS listener not configured",
			port:         authserverrunner.TLSListenerPort,
			authServerRC: &authserverconfig.RunConfig{},
		},
		{
			name:         "listener configured without telemetry",
			port:         4483,
			authServerRC: &authserverconfig.RunConfig{TLSListener: &authserverconfig.TLSListenerRunConfig{}},
		},
		{
			name:         "vMCP port conflicts",
			port:         authserverrunner.TLSListenerPort,
			authServerRC: &authserverconfig.RunConfig{TLSListener: &authserverconfig.TLSListenerRunConfig{}},
			wantErr:      true,
			errContains:  "8443",
		},
		{
			name: "diagnostics port conflicts",
			port: 4483,
			telemetryCfg: &telemetry.Config{
				EnablePrometheusMetricsPath: true,
				PrometheusPort:              authserverrunner.TLSListenerPort,
			},
			authServerRC: &authserverconfig.RunConfig{TLSListener: &authserverconfig.TLSListenerRunConfig{}},
			wantErr:      true,
			errContains:  "diagnostics",
		},
		{
			name: "disabled diagnostics do not conflict",
			port: 4483,
			telemetryCfg: &telemetry.Config{
				PrometheusPort: authserverrunner.TLSListenerPort,
			},
			authServerRC: &authserverconfig.RunConfig{TLSListener: &authserverconfig.TLSListenerRunConfig{}},
		},
		{
			name: "default diagnostics port does not conflict",
			port: 4483,
			telemetryCfg: &telemetry.Config{
				EnablePrometheusMetricsPath: true,
			},
			authServerRC: &authserverconfig.RunConfig{TLSListener: &authserverconfig.TLSListenerRunConfig{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateAuthServerListenerPorts(tc.port, tc.telemetryCfg, tc.authServerRC)
			if tc.wantErr {
				require.ErrorContains(t, err, tc.errContains)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestVMCPNamespace(t *testing.T) {
	t.Run("defaults to local", func(t *testing.T) {
		t.Setenv("VMCP_NAMESPACE", "")

		assert.Equal(t, "local", vmcpNamespace())
	})

	t.Run("uses environment value", func(t *testing.T) {
		t.Setenv("VMCP_NAMESPACE", "toolhive-system")

		assert.Equal(t, "toolhive-system", vmcpNamespace())
	})
}

// TestRunDiscovery_ZeroBackends exercises the branch in runDiscovery where the
// discoverer succeeds but returns no backends. The function must return a
// non-error, an empty (non-nil) backend slice, and pass through the client and
// registry it received.
func TestRunDiscovery_ZeroBackends(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	discoverer := aggregatormocks.NewMockBackendDiscoverer(ctrl)
	backendClient := vmcpmocks.NewMockBackendClient(ctrl)
	registry := clientmocks.NewMockOutgoingAuthRegistry(ctrl)

	const groupRef = "test-group"
	discoverer.EXPECT().
		Discover(gomock.Any(), groupRef).
		Return([]vmcp.Backend{}, nil)

	backends, gotClient, gotRegistry, err := runDiscovery(t.Context(), groupRef, discoverer, backendClient, registry)

	require.NoError(t, err)
	assert.NotNil(t, backends)
	assert.Empty(t, backends)
	assert.Same(t, backendClient, gotClient)
	assert.Same(t, registry, gotRegistry)
}
