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
)

func captureScopeDiagnostics(t *testing.T) *logSyncBuffer {
	t.Helper()
	var logs logSyncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsFinalNames(t *testing.T) {
	for _, merge := range []bool{false, true} {
		t.Run(map[bool]string{false: "aggregate", true: "merge"}[merge], func(t *testing.T) {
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
			var got *aggregator.AggregatedCapabilities
			var err error
			if merge {
				resolved := &aggregator.ResolvedCapabilities{}
				inner.EXPECT().MergeCapabilities(gomock.Any(), resolved, nil).Return(result, nil)
				got, err = observed.MergeCapabilities(t.Context(), resolved, nil)
			} else {
				inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(result, nil)
				got, err = observed.AggregateCapabilities(t.Context(), nil)
			}
			require.NoError(t, err)
			require.Same(t, result, got, "diagnostics must preserve the advertised view and routing")
			require.Equal(t, []vmcp.Tool{{Name: "backend_read", BackendID: "backend"}, {Name: "renamed_write", BackendID: "backend"}}, got.Tools)
			require.Len(t, got.RoutingTable.Tools, 2)
			require.Contains(t, logs.String(), `"tools":["a_typo","z_typo"]`)
			require.Contains(t, logs.String(), "current aggregated view")
			require.NotContains(t, logs.String(), "new_rule")
			require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
		})
	}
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
		})
	}
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	require.Same(t, inner, withScopeToolDiagnostics(inner, nil), "omitted policy keeps the existing aggregator")
	require.Nil(t, withScopeToolDiagnostics(nil, &vmcp.ScopeAuthorizationConfig{}))
}

//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestScopeToolDiagnosticsOnlyOnAggregationRefresh(t *testing.T) {
	logs := captureScopeDiagnostics(t)
	inner := aggmocks.NewMockAggregator(gomock.NewController(t))
	result := &aggregator.AggregatedCapabilities{Tools: []vmcp.Tool{{Name: "backend_read"}}}
	inner.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(result, nil).Times(2)
	observed := withScopeToolDiagnostics(inner, &vmcp.ScopeAuthorizationConfig{
		Tools: map[string]vmcp.OAuthScopeSet{"typo": {"read"}},
	})
	cached := aggregator.NewCachingAggregator(observed, time.Hour)
	ctx := auth.WithIdentity(t.Context(), &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
		Subject: "alice", Claims: map[string]any{"iss": "https://issuer.example", "sub": "alice"},
	}})
	for range 2 {
		got, err := cached.AggregateCapabilities(ctx, []vmcp.Backend{{ID: "backend"}})
		require.NoError(t, err)
		require.Same(t, result, got)
	}
	require.Equal(t, 1, strings.Count(logs.String(), "current aggregated view"), "cache hits must stay quiet")
	cached.(aggregator.CacheInvalidator).InvalidateAll()
	_, err := cached.AggregateCapabilities(ctx, []vmcp.Backend{{ID: "backend"}})
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(logs.String(), "current aggregated view"), "a fresh sweep rechecks the catalog")
}
