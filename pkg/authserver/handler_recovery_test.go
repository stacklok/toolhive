// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

// panicSentinel is the value panickingProvider panics with. It must never
// reach a response body.
const panicSentinel = "sentinel-panic-value-3918"

// panickingProvider is an upstream provider whose AuthorizationURL panics.
// Every other method is the nil embedded interface and is never reached.
type panickingProvider struct {
	upstream.OAuth2Provider
}

func (panickingProvider) AuthorizationURL(string, string, ...upstream.AuthorizationOption) (string, error) {
	panic(panicSentinel)
}

// TestServerHandlerRecoversPanic pins that a panic inside an auth server
// handler, before it writes anything, returns a plain 500, is logged once at
// ERROR by the recovery middleware, and leaves the handler serving.
//
//nolint:paralleltest // swaps the process-global slog default handler
func TestServerHandlerRecoversPanic(t *testing.T) {
	// Not parallel: swaps the process-global slog default handler.
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { assert.NoError(t, stor.Close()) })
	client := eligibleConsentClient()
	client.Audience = []string{"https://mcp.example.com"}
	require.NoError(t, stor.RegisterClient(t.Context(), client))

	srv, err := New(t.Context(), consentExemptConfig(
		func(context.Context, *UpstreamConfig) (upstream.OAuth2Provider, error) {
			return panickingProvider{}, nil
		}), stor)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, srv.Close()) })

	capture := newCapturingSlogHandler()
	prev := slog.Default()
	slog.SetDefault(slog.New(capture))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// A consent-exempt client goes straight from /oauth/authorize to the
	// upstream leg, where AuthorizationURL panics.
	authorize := "/oauth/authorize?" + url.Values{
		"client_id":             {client.ID},
		"redirect_uri":          {client.RedirectURIs[0]},
		"response_type":         {"code"},
		"state":                 {"client-state-value"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
	}.Encode()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authorize, nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "Internal Server Error\n", rec.Body.String())
	assert.NotContains(t, rec.Body.String(), panicSentinel, "the panic value must not reach the client")
	assert.Empty(t, rec.Header().Values("X-Request-Id"), "the request ID must not be returned to the client")

	errorLines := capture.messages(slog.LevelError, "")
	require.Len(t, errorLines, 1, "the panic must be logged exactly once at ERROR")
	assert.Equal(t, "panic recovered", errorLines[0])
	assert.Len(t, capture.recordsContaining(panicSentinel), 1, "the ERROR line must carry the panic value")

	// The next request to the same handler is served normally.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Header().Values("X-Request-Id"), "the request ID must not be returned to the client")
}
