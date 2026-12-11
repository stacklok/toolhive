// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	aggmocks "github.com/stacklok/toolhive/pkg/vmcp/aggregator/mocks"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/headerforward"
)

func captureScopeDiagnostics(t *testing.T) *logSyncBuffer {
	t.Helper()
	var logs logSyncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsFinalNames(t *testing.T) {
	logs := captureScopeDiagnostics(t)
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	policy := &vmcp.ScopeAuthorizationConfig{Tools: map[string]vmcp.OAuthScopeSet{
		"backend_read": {"read"}, "renamed_write": {"write"}, "z_typo": {"write"}, "a_typo": {"read"},
	}}
	observed := withScopeToolDiagnostics(inner, policy)
	// Caller changes after publication must not change which rules are diagnosed.
	delete(policy.Tools, "a_typo")
	policy.Tools["new_rule"] = vmcp.OAuthScopeSet{"admin"}
	result := &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "backend_read", BackendID: "backend"}, {Name: "renamed_write", BackendID: "backend"}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{
			"backend_read": {WorkloadID: "backend"}, "renamed_write": {WorkloadID: "backend"},
		}},
	}
	inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(result, nil)
	got, err := observed.AggregateCapabilities(t.Context(), nil)
	require.NoError(t, err)
	require.Same(t, result, got, "diagnostics must preserve the advertised view and routing")
	require.Equal(t, []vmcp.Tool{{Name: "backend_read", BackendID: "backend"}, {Name: "renamed_write", BackendID: "backend"}}, got.Tools)
	require.Len(t, got.RoutingTable.Tools, 2)
	require.Contains(t, logs.String(), `"tools":["a_typo","z_typo"]`)
	require.Contains(t, logs.String(), "current aggregated view")
	require.NotContains(t, logs.String(), "new_rule")
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsIncompleteViews(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result *aggregator.AggregatedCapabilities
		err    error
		cancel bool
		warn   bool
	}{
		{name: "failed sweep", err: errors.New("backend unavailable")},
		{name: "nil view"},
		{name: "cancelled partial sweep", result: &aggregator.AggregatedCapabilities{}, cancel: true},
		{name: "pending authorization", result: &aggregator.AggregatedCapabilities{
			Pending: map[string]*authtypes.DelegatedAuthRequiredError{"backend": {}},
		}},
		{name: "partial tools list", result: &aggregator.AggregatedCapabilities{
			UnavailableLists: map[string][]string{"backend": {"prompts/list", "tools/list"}},
		}},
		{name: "unrelated list failure", result: &aggregator.AggregatedCapabilities{
			UnavailableLists: map[string][]string{"backend": {"prompts/list"}},
		}, warn: true},
		{name: "complete matching final name", result: &aggregator.AggregatedCapabilities{Tools: []vmcp.Tool{{Name: "backend_read"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureScopeDiagnostics(t)
			inner := aggmocks.NewMockAggregator(gomock.NewController(t))
			inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(tc.result, tc.err)
			observed := withScopeToolDiagnostics(inner, &vmcp.ScopeAuthorizationConfig{
				Tools: map[string]vmcp.OAuthScopeSet{"backend_read": {"read"}},
			})
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			if tc.cancel {
				cancel()
			}
			got, err := observed.AggregateCapabilities(ctx, nil)
			if tc.result == nil {
				require.Nil(t, got)
			} else {
				require.Same(t, tc.result, got)
			}
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.warn, strings.Contains(logs.String(), "current aggregated view"))
			// Suppressed or matching views must not consume the first useful warning.
			inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{}, nil)
			_, err = observed.AggregateCapabilities(t.Context(), nil)
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
			if tc.warn {
				require.Equal(t, 1, strings.Count(logs.String(), `"level":"DEBUG"`))
			} else {
				require.NotContains(t, logs.String(), `"level":"DEBUG"`)
			}
		})
	}
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	require.Same(t, inner, withScopeToolDiagnostics(inner, nil), "omitted policy keeps the existing aggregator")
	require.Nil(t, withScopeToolDiagnostics(nil, &vmcp.ScopeAuthorizationConfig{}))
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsWarnBoundAcrossViews(t *testing.T) {
	logs := captureScopeDiagnostics(t)
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	readView := &aggregator.AggregatedCapabilities{Tools: []vmcp.Tool{{Name: "backend_read"}}}
	writeView := &aggregator.AggregatedCapabilities{Tools: []vmcp.Tool{{Name: "backend_write"}}}
	var calls []any
	for _, view := range []*aggregator.AggregatedCapabilities{readView, writeView, readView, writeView, readView, writeView, readView} {
		calls = append(calls, inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(view, nil))
	}
	gomock.InOrder(calls...)
	observed := withScopeToolDiagnostics(inner, &vmcp.ScopeAuthorizationConfig{
		Tools: map[string]vmcp.OAuthScopeSet{"backend_read": {"read"}, "backend_write": {"write"}},
	})
	cached := aggregator.NewCachingAggregator(observed, time.Hour)
	identity := func(subject string) context.Context {
		return auth.WithIdentity(t.Context(), &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
			Subject: subject, Claims: map[string]any{"iss": "https://issuer.example", "sub": subject},
		}})
	}
	alice := identity("alice")
	for _, tc := range []struct {
		ctx  context.Context
		view *aggregator.AggregatedCapabilities
	}{
		{alice, readView},
		{alice, readView}, // Cache hits do not repeat either diagnostic level.
		{identity("bob"), writeView},
		{headerforward.WithForwardedHeaders(alice, map[string]string{"X-View": "a"}), readView},
		{headerforward.WithForwardedHeaders(alice, map[string]string{"X-View": "b"}), writeView},
	} {
		got, err := cached.AggregateCapabilities(tc.ctx, []vmcp.Backend{{ID: "backend"}})
		require.NoError(t, err)
		require.Same(t, tc.view, got)
	}
	cached.(aggregator.CacheInvalidator).InvalidateAll()
	_, err := cached.AggregateCapabilities(alice, []vmcp.Backend{{ID: "backend"}})
	require.NoError(t, err)
	// Even repeated expiry and alternating missing sets cannot increase WARN volume.
	expiring := aggregator.NewCachingAggregator(observed, time.Nanosecond)
	for range 2 {
		_, err = expiring.AggregateCapabilities(alice, []vmcp.Backend{{ID: "backend"}})
		require.NoError(t, err)
	}
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
	require.Equal(t, 6, strings.Count(logs.String(), `"level":"DEBUG"`))
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsConcurrentRefreshes(t *testing.T) {
	logs := captureScopeDiagnostics(t)
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	const refreshes = 16
	inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{}, nil).Times(refreshes)
	observed := withScopeToolDiagnostics(inner, &vmcp.ScopeAuthorizationConfig{
		Tools: map[string]vmcp.OAuthScopeSet{"backend_read": {"read"}},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	start := make(chan struct{})
	results := make(chan error, refreshes)
	for range refreshes {
		go func() {
			<-start
			_, err := observed.AggregateCapabilities(ctx, nil)
			results <- err
		}()
	}
	close(start)
	for range refreshes {
		select {
		case err := <-results:
			require.NoError(t, err)
		case <-ctx.Done():
			require.FailNow(t, "aggregation refreshes did not finish", ctx.Err())
		}
	}
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
	require.Equal(t, refreshes-1, strings.Count(logs.String(), `"level":"DEBUG"`))
}
