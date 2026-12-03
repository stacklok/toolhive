// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

func TestConnectURL(t *testing.T) {
	t.Parallel()

	upstreams := []UpstreamConfig{
		{Name: "idp", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
		{Name: "github", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()},
	}
	tests := []struct {
		name     string
		mutate   func(*Config)
		provider string
		want     string
		wantErr  bool
	}{
		{
			name:     "issuer is the base",
			provider: "github",
			want:     "https://gw.example.com/oauth/connect?provider=github",
		},
		{
			name: "authorization base wins over issuer, with its path",
			mutate: func(c *Config) {
				c.AuthorizationEndpointBaseURL = "https://public.example.com/base"
			},
			provider: "github",
			want:     "https://public.example.com/base/oauth/connect?provider=github",
		},
		{
			name:     "issuer with a path",
			mutate:   func(c *Config) { c.Issuer = "https://gw.example.com/v1/mcp/broker" },
			provider: "github",
			want:     "https://gw.example.com/v1/mcp/broker/oauth/connect?provider=github",
		},
		{name: "unknown provider", provider: "gitlab", wantErr: true},
		{name: "identity provider", provider: "idp", wantErr: true},
		{
			name:     "user-keyed storage off",
			mutate:   func(c *Config) { c.UserKeyedUpstreamStorage, c.ConnectEntryPoint = false, false },
			provider: "github", wantErr: true,
		},
		{
			name:     "entry point off",
			mutate:   func(c *Config) { c.ConnectEntryPoint = false },
			provider: "github", wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { _ = stor.Close() })
			cfg := Config{
				Issuer:                   "https://gw.example.com",
				KeyProvider:              keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:              &servercrypto.HMACSecrets{Current: validHMACSecret()},
				Upstreams:                upstreams,
				AllowedAudiences:         []string{"https://mcp.example.com"},
				UserKeyedUpstreamStorage: true,
				ConnectEntryPoint:        true,
			}
			if tt.mutate != nil {
				tt.mutate(&cfg)
			}
			srv, err := New(t.Context(), cfg, stor)
			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Close() })

			got, err := ConnectURL(srv, tt.provider)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrConnectUnavailable)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("a server without the capability", func(t *testing.T) {
		t.Parallel()
		got, err := ConnectURL(capabilityFreeServer{}, "github")
		require.ErrorIs(t, err, ErrConnectUnavailable)
		assert.Empty(t, got)
	})
}

func TestConfigValidate_ConnectEntryPoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "entry point with user-keyed storage", mutate: func(c *Config) {
			c.ConnectEntryPoint, c.UserKeyedUpstreamStorage = true, true
		}},
		{name: "entry point with a return URL", mutate: func(c *Config) {
			c.ConnectEntryPoint, c.UserKeyedUpstreamStorage = true, true
			c.ConnectReturnURL = "https://app.example.com/done?a=1&b=2"
		}},
		{name: "storage alone", mutate: func(c *Config) { c.UserKeyedUpstreamStorage = true }},
		{
			name:    "entry point without user-keyed storage",
			mutate:  func(c *Config) { c.ConnectEntryPoint = true },
			wantErr: "ConnectEntryPoint requires UserKeyedUpstreamStorage",
		},
		{
			name: "return URL without the entry point",
			mutate: func(c *Config) {
				c.UserKeyedUpstreamStorage = true
				c.ConnectReturnURL = "https://app.example.com/done"
			},
			wantErr: "ConnectReturnURL requires ConnectEntryPoint",
		},
		{
			name: "a return URL that is not https",
			mutate: func(c *Config) {
				c.ConnectEntryPoint, c.UserKeyedUpstreamStorage = true, true
				c.ConnectReturnURL = "http://app.example.com/done"
			},
			wantErr: "connect return URL",
		},
		{
			name: "a return URL with a query that does not parse",
			mutate: func(c *Config) {
				c.ConnectEntryPoint, c.UserKeyedUpstreamStorage = true, true
				c.ConnectReturnURL = "https://app.example.com/done?a=%zz"
			},
			wantErr: "connect return URL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := Config{
				Issuer:           "https://gw.example.com",
				KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				HMACSecrets:      &servercrypto.HMACSecrets{Current: validHMACSecret()},
				Upstreams:        []UpstreamConfig{{Name: "idp", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
				AllowedAudiences: []string{"https://mcp.example.com"},
			}
			tt.mutate(&cfg)
			err := cfg.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}
