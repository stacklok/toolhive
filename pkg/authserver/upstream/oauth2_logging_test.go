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

// infoRecorder is a slog.Handler enabled at INFO and above that keeps every
// record it handles.
type infoRecorder struct {
	mu      sync.Mutex
	records []slog.Record
}

func (*infoRecorder) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (h *infoRecorder) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *infoRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *infoRecorder) WithGroup(string) slog.Handler      { return h }

// count returns how many handled records carry message msg.
func (h *infoRecorder) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		if r.Message == msg {
			n++
		}
	}
	return n
}

// TestNewOAuth2Provider_SilentAtInfo pins that building a provider reports
// success only at DEBUG, while synthesis mode still surfaces its WARN once.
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
			logs := &infoRecorder{}
			prev := slog.Default()
			slog.SetDefault(slog.New(logs))
			t.Cleanup(func() { slog.SetDefault(prev) })

			_, err := NewOAuth2Provider(&OAuth2Config{
				CommonOAuthConfig: CommonOAuthConfig{
					ClientID:    "test-client",
					RedirectURI: "https://example.com/oauth/callback",
				},
				AuthorizationEndpoint: "https://idp.example.com/authorize",
				TokenEndpoint:         "https://idp.example.com/token",
				UserInfo:              tt.userInfo,
			})
			require.NoError(t, err)

			assert.Zero(t, logs.count(creatingMsg), "construction start must not log at INFO")
			assert.Zero(t, logs.count(createdMsg), "construction success must not log at INFO")
			assert.Equal(t, tt.wantSynthesis, logs.count(synthesisMsg))
		})
	}
}
