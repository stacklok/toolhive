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

// recordingHandler is a slog.Handler enabled at every level that keeps each
// record it handles.
type recordingHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (*recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

// matching returns the handled records that carry message msg.
func (h *recordingHandler) matching(msg string) []slog.Record {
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

// TestNewOAuth2Provider_LogsAtDebug pins that building a provider reports its
// start and success once each, at DEBUG, with the endpoint fields.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestNewOAuth2Provider_LogsAtDebug(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	const (
		creatingMsg = "creating OAuth2 provider"
		createdMsg  = "oauth2 provider created successfully"
	)

	cfg := &OAuth2Config{
		CommonOAuthConfig: CommonOAuthConfig{
			ClientID:    "test-client",
			RedirectURI: "https://example.com/oauth/callback",
		},
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
		UserInfo:              &UserInfoConfig{EndpointURL: "https://idp.example.com/userinfo"},
	}

	logs := &recordingHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(logs))
	defer slog.SetDefault(prev)

	_, err := NewOAuth2Provider(cfg)
	require.NoError(t, err)

	for _, msg := range []string{creatingMsg, createdMsg} {
		records := logs.matching(msg)
		require.Len(t, records, 1, "%q must be logged once", msg)
		assert.Equal(t, slog.LevelDebug, records[0].Level, "%q must be logged at DEBUG", msg)
		attrs := map[string]string{}
		records[0].Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.String()
			return true
		})
		assert.Equal(t, cfg.AuthorizationEndpoint, attrs["authorization_endpoint"])
		assert.Equal(t, cfg.TokenEndpoint, attrs["token_endpoint"])
	}
}
