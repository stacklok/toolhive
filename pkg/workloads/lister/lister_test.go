// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package lister_test

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/adrg/xdg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/permissions"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/state"
	tt "github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads/lister"
	statusmocks "github.com/stacklok/toolhive/pkg/workloads/statuses/mocks"
)

func TestRunConfigJSONNamesMatchRunner(t *testing.T) {
	t.Parallel()

	runnerType := reflect.TypeFor[runner.RunConfig]()
	jsonName := func(f reflect.StructField) string {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		return name
	}
	wantNames := map[string]string{
		"IsolateNetwork":    "isolate_network",
		"PermissionProfile": "permission_profile",
	}
	for f := range reflect.TypeFor[lister.RunConfig]().Fields() {
		wantNames[f.Name] = jsonName(f)
	}
	for field, want := range wantNames {
		f, ok := runnerType.FieldByName(field)
		require.True(t, ok, "runner.RunConfig has no field %s", field)
		assert.Equal(t, want, jsonName(f), "JSON name of %s", field)
	}
	f, _ := runnerType.FieldByName("PermissionProfile")
	assert.Equal(t, reflect.TypeFor[*permissions.Profile](), f.Type)
}

func runnerLoader(ctx context.Context, name string) (lister.RunConfig, error) {
	rc, err := runner.LoadState(ctx, name)
	if err != nil {
		return lister.RunConfig{}, err
	}
	return lister.RunConfig{
		RemoteURL:       rc.RemoteURL,
		Transport:       rc.Transport,
		ProxyMode:       rc.ProxyMode,
		Port:            rc.Port,
		Group:           rc.Group,
		ContainerLabels: rc.ContainerLabels,
	}, nil
}

func saveRunConfigs(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	remote := func(name, url string, port int, transport tt.TransportType) *runner.RunConfig {
		return &runner.RunConfig{BaseName: name, RemoteURL: url, Port: port, Transport: transport}
	}
	isolated := func(name, mode string) *runner.RunConfig {
		return &runner.RunConfig{
			BaseName:       name,
			IsolateNetwork: true,
			PermissionProfile: &permissions.Profile{
				Network: &permissions.NetworkPermissions{Mode: mode},
			},
		}
	}
	http := remote("remote-http", "https://h.test/mcp/v1", 8080, tt.TransportTypeStreamableHTTP)
	http.Group = "g1"
	http.ContainerLabels = map[string]string{"env": "prod"}
	stdio := remote("remote-stdio", "https://example.com", 9090, tt.TransportTypeStdio)
	stdio.Group = "g2"
	stdioSSE := remote("remote-stdio-sse", "https://example.com/x", 9091, tt.TransportTypeStdio)
	stdioSSE.ProxyMode = tt.ProxyModeSSE
	configs := []*runner.RunConfig{
		http,
		stdio,
		stdioSSE,
		remote("remote-sse", "https://example.com/sse", 0, tt.TransportTypeSSE),
		remote("remote-stopped", "https://example.com", 1, ""),
		remote("remote-unhealthy", "https://example.com", 2, ""),
		remote("remote-retrying", "https://example.com", 3, ""),
		remote("remote-unauthenticated", "https://example.com", 4, ""),
		remote("remote-no-status", "https://example.com", 5, ""),
		isolated("local-host", "host"),
		isolated("local-none", "none"),
	}
	for _, rc := range configs {
		require.NoError(t, rc.SaveState(ctx))
	}
	dir := filepath.Join(xdg.StateHome, state.DefaultAppName, state.RunConfigsDir)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "corrupt.json"), []byte("{"), 0o600))
}

func newStatusManager(t *testing.T) *statusmocks.MockStatusManager {
	t.Helper()
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	statusByName := map[string]rt.WorkloadStatus{
		"remote-http":            rt.WorkloadStatusRunning,
		"remote-sse":             rt.WorkloadStatusRunning,
		"remote-stdio":           rt.WorkloadStatusRunning,
		"remote-stdio-sse":       rt.WorkloadStatusRunning,
		"remote-stopped":         rt.WorkloadStatusStopped,
		"remote-unhealthy":       rt.WorkloadStatusUnhealthy,
		"remote-retrying":        rt.WorkloadStatusAuthRetrying,
		"remote-unauthenticated": rt.WorkloadStatusUnauthenticated,
	}
	sm := statusmocks.NewMockStatusManager(gomock.NewController(t))
	sm.EXPECT().ListWorkloads(gomock.Any(), gomock.Any(), gomock.Any()).
		Return([]core.Workload{{Name: "container"}}, nil).AnyTimes()
	sm.EXPECT().GetWorkload(gomock.Any(), gomock.Any()).
		DoAndReturn(func(_ context.Context, name string) (core.Workload, error) {
			status, ok := statusByName[name]
			if !ok {
				return core.Workload{}, assert.AnError
			}
			return core.Workload{
				Name:          name,
				Status:        status,
				StatusContext: "ctx",
				CreatedAt:     created,
			}, nil
		}).AnyTimes()
	return sm
}

// captureLogs isolates slog output per call so the two loaders' logs compare.
func captureLogs(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})))
	defer slog.SetDefault(prev)
	fn()
	return buf.String()
}

func TestListWorkloadsMatchesRunnerLoadState(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()
	saveRunConfigs(t)

	ctx := context.Background()
	sm := newStatusManager(t)
	light := lister.NewFromStatusManager(sm)
	full := lister.NewFromStatusManager(sm, lister.WithRunConfigLoader(runnerLoader))

	cases := []struct {
		name      string
		listAll   bool
		filters   []string
		wantNames []string
	}{
		{
			name:    "listAll",
			listAll: true,
			wantNames: []string{"container", "remote-http", "remote-retrying", "remote-sse",
				"remote-stdio-sse", "remote-stdio", "remote-stopped", "remote-unauthenticated",
				"remote-unhealthy"},
		},
		{
			name: "default visibility",
			wantNames: []string{"container", "remote-http", "remote-retrying", "remote-sse",
				"remote-stdio-sse", "remote-stdio", "remote-unauthenticated", "remote-unhealthy"},
		},
		{
			name:      "label filter",
			filters:   []string{"env=prod"},
			wantNames: []string{"container", "remote-http"},
		},
		{name: "invalid label filter", filters: []string{"bad"}, wantNames: []string{"container"}},
	}
	list := func(l *lister.Lister, listAll bool, filters []string) ([]core.Workload, string) {
		var got []core.Workload
		logs := captureLogs(t, func() {
			var err error
			got, err = l.ListWorkloads(ctx, listAll, filters...)
			require.NoError(t, err)
		})
		return got, logs
	}
	for _, tc := range cases {
		got, gotLogs := list(light, tc.listAll, tc.filters)
		want, wantLogs := list(full, tc.listAll, tc.filters)

		assert.Equal(t, want, got, tc.name)
		assert.Equal(t, wantLogs, gotLogs, tc.name)
		assert.NotEmpty(t, gotLogs, tc.name)
		names := make([]string, 0, len(got))
		for _, w := range got {
			names = append(names, w.Name)
		}
		assert.Equal(t, tc.wantNames, names, tc.name)
	}

	all, err := light.ListWorkloads(ctx, true)
	require.NoError(t, err)
	urls := map[string]string{}
	for _, w := range all {
		urls[w.Name] = w.URL + " " + w.ProxyMode
	}
	assert.Equal(t, "http://127.0.0.1:8080/mcp/v1 streamable-http", urls["remote-http"])
	assert.Equal(t, " sse", urls["remote-sse"])
	assert.Equal(t, "http://127.0.0.1:9091/x#remote-stdio-sse sse", urls["remote-stdio-sse"])
}

//nolint:paralleltest // t.Setenv is incompatible with t.Parallel
func TestListWorkloadsRemoteStatusVisibility(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()
	cases := []struct {
		status         rt.WorkloadStatus
		defaultVisible bool
	}{
		{status: rt.WorkloadStatusRunning, defaultVisible: true},
		{status: rt.WorkloadStatusAuthRetrying, defaultVisible: true},
		{status: rt.WorkloadStatusUnauthenticated, defaultVisible: true},
		{status: rt.WorkloadStatusUnhealthy, defaultVisible: true},
		{status: rt.WorkloadStatusStarting, defaultVisible: false},
		{status: rt.WorkloadStatusStopping, defaultVisible: false},
		{status: rt.WorkloadStatusStopped, defaultVisible: false},
		{status: rt.WorkloadStatusRemoving, defaultVisible: false},
		{status: rt.WorkloadStatusError, defaultVisible: false},
		{status: rt.WorkloadStatusPolicyStopped, defaultVisible: false},
		{status: rt.WorkloadStatusUnknown, defaultVisible: false},
	}

	rc := &runner.RunConfig{
		BaseName:  "remote-target",
		RemoteURL: "https://example.com/mcp",
		Port:      8080,
		Transport: tt.TransportTypeStreamableHTTP,
	}
	require.NoError(t, rc.SaveState(ctx))

	for _, tc := range cases {
		t.Run(string(tc.status), func(t *testing.T) {
			for _, listAll := range []bool{false, true} {
				sm := statusmocks.NewMockStatusManager(gomock.NewController(t))
				sm.EXPECT().ListWorkloads(gomock.Any(), listAll, gomock.Any()).Return(nil, nil)
				sm.EXPECT().GetWorkload(gomock.Any(), "remote-target").Return(core.Workload{
					Name:   "remote-target",
					Status: tc.status,
				}, nil)

				got, err := lister.NewFromStatusManager(sm).ListWorkloads(ctx, listAll)
				require.NoError(t, err)

				wantVisible := listAll || tc.defaultVisible
				if wantVisible {
					require.Len(t, got, 1, "listAll=%v status=%s", listAll, tc.status)
					assert.Equal(t, tc.status, got[0].Status)
				} else {
					assert.Empty(t, got, "listAll=%v status=%s", listAll, tc.status)
				}
			}
		})
	}
}
