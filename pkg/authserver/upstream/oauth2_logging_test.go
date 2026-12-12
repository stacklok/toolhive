// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstream

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// levelRecorder is a slog.Handler enabled at minLevel and above that keeps
// every record it handles.
type levelRecorder struct {
	minLevel slog.Level
	mu       sync.Mutex
	records  []slog.Record
}

func (h *levelRecorder) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *levelRecorder) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *levelRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *levelRecorder) WithGroup(string) slog.Handler      { return h }

// count returns how many handled records carry message msg.
func (h *levelRecorder) count(msg string) int {
	return len(h.matching(msg))
}

// matching returns the handled records that carry message msg.
func (h *levelRecorder) matching(msg string) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.records {
		if r.Message == msg {
			out = append(out, r)
		}
	}
	return out
}

// recordAttrs returns r's attributes keyed by name.
func recordAttrs(r slog.Record) map[string]string {
	attrs := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	return attrs
}

// buildWithDefault installs a levelRecorder enabled at minLevel as the slog
// default, constructs a provider from cfg, restores the previous default and
// returns the recorder. Callers must not run in parallel.
func buildWithDefault(t *testing.T, minLevel slog.Level, cfg *OAuth2Config) *levelRecorder {
	t.Helper()
	logs := &levelRecorder{minLevel: minLevel}
	prev := slog.Default()
	slog.SetDefault(slog.New(logs))
	defer slog.SetDefault(prev)
	_, err := NewOAuth2Provider(cfg)
	require.NoError(t, err)
	return logs
}

// TestNewOAuth2Provider_SilentAtInfo pins that building a provider reports
// its start and success only at DEBUG, with the endpoint fields, while
// synthesis mode still surfaces its WARN once.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestNewOAuth2Provider_SilentAtInfo(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	const (
		creatingMsg  = "creating OAuth2 provider"
		createdMsg   = "oauth2 provider created successfully"
		synthesisMsg = "oauth2 upstream has no userinfo configured; using synthesis mode " +
			"(non-PII subject from access token, no Name/Email). Configure " +
			"userInfo if a real identity endpoint exists."
	)

	tests := []struct {
		name          string
		userInfo      *UserInfoConfig
		wantSynthesis int
	}{
		{
			name:          "with userinfo",
			userInfo:      &UserInfoConfig{EndpointURL: "https://idp.example.com/userinfo"},
			wantSynthesis: 0,
		},
		{
			name:          "without userinfo",
			wantSynthesis: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &OAuth2Config{
				CommonOAuthConfig: CommonOAuthConfig{
					ClientID:    "test-client",
					RedirectURI: "https://example.com/oauth/callback",
				},
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
				UserInfo:              tt.userInfo,
			}

			logs := buildWithDefault(t, slog.LevelInfo, cfg)
			assert.Zero(t, logs.count(creatingMsg), "construction start must not log at INFO")
			assert.Zero(t, logs.count(createdMsg), "construction success must not log at INFO")
			assert.Equal(t, tt.wantSynthesis, logs.count(synthesisMsg))

			// The two lines are still emitted at DEBUG, with their endpoint fields.
			debugLogs := buildWithDefault(t, slog.LevelDebug, cfg)
			for _, msg := range []string{creatingMsg, createdMsg} {
				records := debugLogs.matching(msg)
				require.Len(t, records, 1, "%q must be logged once at DEBUG", msg)
				assert.Equal(t, slog.LevelDebug, records[0].Level)
				attrs := recordAttrs(records[0])
				assert.Equal(t, cfg.AuthorizationEndpoint, attrs["authorization_endpoint"])
				assert.Equal(t, cfg.TokenEndpoint, attrs["token_endpoint"])
			}
		})
	}
}
