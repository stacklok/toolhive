// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

func twoUpstreamConnectConfig(issuer string) *authserver.RunConfig {
	cfg := minimalRunnerConsentConfig(issuer)
	cfg.Upstreams[0].Name = "idp"
	second := cfg.Upstreams[0]
	second.Name = "github"
	second.OAuth2Config = &authserver.OAuth2UpstreamRunConfig{
		AuthorizationEndpoint: "https://github.example.com/authorize",
		TokenEndpoint:         "https://github.example.com/token",
		ClientID:              "github-client",
		RedirectURI:           issuer + "/oauth/callback/github",
	}
	cfg.Upstreams = append(cfg.Upstreams, second)
	// github's route sits under idp's /oauth/callback, so idp proves its issuer.
	first := *cfg.Upstreams[0].OAuth2Config
	first.Issuer = "https://upstream.example.com"
	cfg.Upstreams[0].OAuth2Config = &first
	return cfg
}

func TestEmbeddedAuthServer_ConnectURL(t *testing.T) {
	t.Parallel()

	newServer := func(t *testing.T, keyed bool, opts ...EmbeddedAuthServerOption) *EmbeddedAuthServer {
		t.Helper()
		const issuer = "https://connect.example.com"
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		if keyed {
			opts = append(opts, WithUserKeyedUpstreamStorage(), WithConnectEntryPoint())
		}
		e, err := NewEmbeddedAuthServerWithStorage(t.Context(), twoUpstreamConnectConfig(issuer), stor, opts...)
		require.NoError(t, err)
		t.Cleanup(func() { _ = e.Close() })
		return e
	}

	t.Run("link and issuer", func(t *testing.T) {
		t.Parallel()
		e := newServer(t, true)
		assert.Equal(t, "https://connect.example.com", e.Issuer())
		link, err := e.ConnectURL("github")
		require.NoError(t, err)
		assert.Equal(t, "https://connect.example.com/oauth/connect?provider=github", link)
	})

	t.Run("unavailable without user-keyed storage", func(t *testing.T) {
		t.Parallel()
		e := newServer(t, false)
		_, err := e.ConnectURL("github")
		require.ErrorIs(t, err, authserver.ErrConnectUnavailable)

		rec := httptest.NewRecorder()
		e.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect?provider=github", nil))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("unavailable with user-keyed storage but without the entry point", func(t *testing.T) {
		t.Parallel()
		e := newServer(t, false, WithUserKeyedUpstreamStorage())
		_, err := e.ConnectURL("github")
		require.ErrorIs(t, err, authserver.ErrConnectUnavailable)

		rec := httptest.NewRecorder()
		e.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect?provider=github", nil))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("entry point without user-keyed storage fails construction", func(t *testing.T) {
		t.Parallel()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		e, err := NewEmbeddedAuthServerWithStorage(t.Context(), twoUpstreamConnectConfig("https://connect-nokeyed.example.com"),
			stor, WithConnectEntryPoint())
		require.Nil(t, e)
		require.ErrorContains(t, err, "ConnectEntryPoint requires UserKeyedUpstreamStorage")
	})

	t.Run("route redirects to the identity provider", func(t *testing.T) {
		t.Parallel()
		e := newServer(t, true)
		rec := httptest.NewRecorder()
		e.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect?provider=github", nil))
		require.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "https://upstream.example.com/authorize")
	})

	t.Run("return URL option redirects the ending", func(t *testing.T) {
		t.Parallel()
		e := newServer(t, true, WithConnectReturnURL("https://app.example.com/done"))
		rec := httptest.NewRecorder()
		e.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect?provider=nope", nil))
		require.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Equal(t, "https://app.example.com/done?result=not_connected", rec.Header().Get("Location"))
	})

	t.Run("invalid return URL fails construction", func(t *testing.T) {
		t.Parallel()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		e, err := NewEmbeddedAuthServerWithStorage(t.Context(), twoUpstreamConnectConfig("https://connect-bad.example.com"),
			stor, WithUserKeyedUpstreamStorage(), WithConnectEntryPoint(),
			WithConnectReturnURL("http://app.example.com/done"))
		require.Nil(t, e)
		require.ErrorContains(t, err, "connect return URL")
	})

	t.Run("return URL without the entry point fails construction", func(t *testing.T) {
		t.Parallel()
		stor := storage.NewMemoryStorage()
		t.Cleanup(func() { _ = stor.Close() })
		e, err := NewEmbeddedAuthServerWithStorage(t.Context(), twoUpstreamConnectConfig("https://connect-noentry.example.com"),
			stor, WithUserKeyedUpstreamStorage(), WithConnectReturnURL("https://app.example.com/done"))
		require.Nil(t, e)
		require.ErrorContains(t, err, "ConnectReturnURL requires ConnectEntryPoint")
	})
}
