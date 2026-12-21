// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateConnectReturnURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "https", url: "https://app.example.com/connected"},
		{name: "https with query", url: "https://app.example.com/connected?a=b"},
		{name: "http loopback", url: "http://127.0.0.1:8080/done"},
		{name: "http localhost", url: "http://localhost/done"},
		{name: "http non-loopback", url: "http://app.example.com/done", wantErr: true},
		{name: "relative", url: "/done", wantErr: true},
		{name: "no host", url: "https:///done", wantErr: true},
		{name: "userinfo", url: "https://user:pw@app.example.com/", wantErr: true},
		{name: "fragment", url: "https://app.example.com/#x", wantErr: true},
		{name: "empty fragment marker", url: "https://app.example.com/#", wantErr: true},
		{name: "other scheme", url: "javascript://app.example.com/%0aalert(1)", wantErr: true},
		{name: "unparsable", url: "https://app.example.com/%zz", wantErr: true},
		{name: "bad percent escape in query", url: "https://app.example.com/done?a=%zz", wantErr: true},
		{name: "semicolon in query", url: "https://app.example.com/done?a=1;b=2", wantErr: true},
		{name: "multi-param query", url: "https://app.example.com/done?a=1&b=2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateConnectReturnURL(tt.url)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestNewHandler_ConnectReturnURL(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		url     string
		wantErr bool
	}{
		{url: ""},
		{url: "http://app.example.com/done", wantErr: true},
	} {
		t.Run(tc.url, func(t *testing.T) {
			t.Parallel()
			provider, oauth2Config, stor, _ := baseTestSetup(t)
			_, _, upstreams := multiUpstreamProviders()
			h, err := NewHandler(provider, oauth2Config, stor, upstreams, WithConnectReturnURL(tc.url))
			if tc.wantErr {
				require.Error(t, err)
				assert.Nil(t, h)
				return
			}
			require.NoError(t, err)
			require.NoError(t, h.Close())
		})
	}
}

func TestConnectResultURLs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		raw           string
		wantConnected string
		wantNot       string
		wantErr       bool
	}{
		{
			name:          "a multi-param query is preserved in both URLs",
			raw:           "https://app.example.com/done?a=1&b=two",
			wantConnected: "https://app.example.com/done?a=1&b=two&result=connected",
			wantNot:       "https://app.example.com/done?a=1&b=two&result=not_connected",
		},
		{name: "a malformed query is rejected", raw: "https://app.example.com/done?a=%zz", wantErr: true},
		{name: "a semicolon in the query is rejected", raw: "https://app.example.com/done?a=1;b=2", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			connected, notConnected, err := connectResultURLs(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantConnected, connected)
			assert.Equal(t, tt.wantNot, notConnected)
		})
	}
}
