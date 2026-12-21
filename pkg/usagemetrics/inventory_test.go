// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package usagemetrics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewInventoryReporter(t *testing.T) {
	t.Parallel()

	snapshot := func(context.Context) (Inventory, error) { return Inventory{}, nil }
	enabled := func() bool { return true }
	fromStudio := func() bool { return false }

	tests := []struct {
		name       string
		snapshot   func(context.Context) (Inventory, error)
		enabled    func() bool
		fromStudio func() bool
		wantErr    string
	}{
		{name: "valid", snapshot: snapshot, enabled: enabled, fromStudio: fromStudio},
		{name: "nil snapshot", enabled: enabled, fromStudio: fromStudio, wantErr: "snapshot function is required"},
		{name: "nil enabled", snapshot: snapshot, fromStudio: fromStudio, wantErr: "enabled function is required"},
		{name: "nil fromStudio", snapshot: snapshot, enabled: enabled, wantErr: "fromStudio function is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, err := NewInventoryReporter(tt.snapshot, tt.enabled, tt.fromStudio)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, defaultInventoryEndpoint, r.client.endpoint)
			assert.NotEqual(t, defaultEndpoint, r.client.endpoint,
				"inventory reports must never go to the tool count endpoint")
			assert.NotEmpty(t, r.instanceID)
		})
	}
}

func TestInventoryRecord(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 10, 30, 0, 0, time.UTC)
	tests := []struct {
		name string
		inv  Inventory
		want InventoryRecord
	}{
		{
			name: "empty inventory still reports zero counts",
			inv:  Inventory{SkillsByClient: map[string]int64{}},
			want: InventoryRecord{Timestamp: "2026-12-14T10:30:00Z"},
		},
		{
			name: "malformed keys fold into other and non-positive counts are dropped",
			inv: Inventory{
				Skills:  3,
				Plugins: 1,
				SkillsByClient: map[string]int64{
					"claude-code":     3,
					"cursor":          0,
					"Not A Client!":   1,
					ValueOther:        1,
					"/home/user/path": 2,
				},
				PluginsByClient: map[string]int64{"codex": 1, "claude-code": -1},
			},
			want: InventoryRecord{
				Timestamp:       "2026-12-14T10:30:00Z",
				SkillCount:      3,
				PluginCount:     1,
				SkillsByClient:  map[string]int64{"claude-code": 3, ValueOther: 4},
				PluginsByClient: map[string]int64{"codex": 1},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.inv.record(now))
		})
	}
}

// inventoryServer records the inventory reports it receives.
type inventoryServer struct {
	*httptest.Server
	requests atomic.Int64
	body     atomic.Value // []byte of the latest request
	ua       atomic.Value // string User-Agent of the latest request
}

func newInventoryServer(t *testing.T) *inventoryServer {
	t.Helper()
	s := &inventoryServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.body.Store(body)
		s.ua.Store(r.Header.Get(userAgentHeader))
		s.requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.Close)
	return s
}

func newTestInventoryReporter(
	endpoint string,
	snapshot func(context.Context) (Inventory, error),
	enabled bool,
	fromStudio bool,
) *InventoryReporter {
	return &InventoryReporter{
		instanceID: "test-instance",
		snapshot:   snapshot,
		enabled:    func() bool { return enabled },
		fromStudio: func() bool { return fromStudio },
		client:     newTestClient(endpoint, "test-anonymous-id"),
		firstDelay: time.Millisecond,
		interval:   time.Hour,
	}
}

func TestInventoryReporterReport(t *testing.T) {
	t.Parallel()

	inv := Inventory{
		Skills:         2,
		SkillsByClient: map[string]int64{"claude-code": 2},
	}
	tests := []struct {
		name         string
		enabled      bool
		fromStudio   bool
		snapshotErr  error
		wantRequests int64
		wantUA       string
	}{
		{name: "sends the snapshot as serve", enabled: true, wantRequests: 1, wantUA: "toolhive/serve "},
		{
			name: "sends the snapshot as UI once Studio used the server", enabled: true, fromStudio: true,
			wantRequests: 1, wantUA: "toolhive/UI ",
		},
		{name: "skips when usage metrics are disabled", enabled: false},
		{name: "skips when the snapshot fails", enabled: true, snapshotErr: errors.New("store unavailable")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newInventoryServer(t)
			snapshotCalls := 0
			r := newTestInventoryReporter(srv.URL, func(context.Context) (Inventory, error) {
				snapshotCalls++
				return inv, tt.snapshotErr
			}, tt.enabled, tt.fromStudio)

			r.report(context.Background())

			assert.Equal(t, tt.wantRequests, srv.requests.Load())
			if !tt.enabled {
				assert.Zero(t, snapshotCalls, "snapshot must not run while usage metrics are disabled")
			}
			if tt.wantRequests == 0 {
				return
			}

			var got map[string]any
			require.NoError(t, json.Unmarshal(srv.body.Load().([]byte), &got))
			assert.NotContains(t, got, "count", "inventory reports carry no tool call count")
			assert.Equal(t, float64(2), got["skill_count"])
			assert.Equal(t, float64(0), got["plugin_count"])
			assert.Equal(t, map[string]any{"claude-code": float64(2)}, got["skills_by_client"])
			assert.NotContains(t, got, "plugins_by_client")
			assert.True(t, strings.HasPrefix(srv.ua.Load().(string), tt.wantUA),
				"User-Agent %q should start with %q", srv.ua.Load(), tt.wantUA)
		})
	}
}

func TestInventoryReporterRun(t *testing.T) {
	t.Parallel()

	srv := newInventoryServer(t)
	r := newTestInventoryReporter(srv.URL, func(context.Context) (Inventory, error) {
		return Inventory{}, nil
	}, true, false)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	require.Eventually(t, func() bool { return srv.requests.Load() == 1 },
		5*time.Second, 10*time.Millisecond, "first report should follow the initial delay")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
	assert.Equal(t, int64(1), srv.requests.Load(), "no further report within the interval")
}
