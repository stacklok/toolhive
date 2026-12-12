// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/authserver/server/keys"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// requestIDRecorder is an http.Handler that records the request ID on each
// request's context.
type requestIDRecorder struct {
	ids []string
}

func (rec *requestIDRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, _ := coreaudit.RequestIDFromContext(r.Context())
	rec.ids = append(rec.ids, id)
	w.WriteHeader(http.StatusNoContent)
}

// serveTwice sends two sequential GET requests for path to handler, each with
// the given X-Request-Id header when it is non-empty, and checks that neither
// response carries an X-Request-Id header.
func serveTwice(t *testing.T, handler http.Handler, path, inboundID string) {
	t.Helper()
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if inboundID != "" {
			req.Header.Set("X-Request-Id", inboundID)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Empty(t, rec.Header().Values("X-Request-Id"), "the request ID must not be returned to the client")
	}
}

// assertMintedIDs checks that ids holds two distinct UUIDs, neither of which
// is the client-sent value.
func assertMintedIDs(t *testing.T, ids []string, inboundID string) {
	t.Helper()
	require.Len(t, ids, 2)
	for _, id := range ids {
		_, err := uuid.Parse(id)
		require.NoError(t, err, "request ID %q must be a UUID", id)
		if inboundID != "" {
			assert.NotEqual(t, inboundID, id, "a client-sent X-Request-Id must not become the request ID")
		}
	}
	assert.NotEqual(t, ids[0], ids[1], "two requests must get different IDs")
}

func TestRequestIDMiddleware(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		inboundID string
	}{
		{name: "no inbound header"},
		{name: "inbound header is ignored", inboundID: "client-value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inner := &requestIDRecorder{}
			serveTwice(t, requestIDMiddleware(inner), "/any", tt.inboundID)
			assertMintedIDs(t, inner.ids, tt.inboundID)
		})
	}
}

// TestServerHandlerRequestID pins that the router New builds applies the
// request ID middleware to a matched route and to an unknown path.
func TestServerHandlerRequestID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		path    string
		install func(r chi.Router, h http.Handler)
	}{
		{
			name:    "matched route",
			path:    "/request-id-probe",
			install: func(r chi.Router, h http.Handler) { r.Method(http.MethodGet, "/request-id-probe", h) },
		},
		{
			name:    "unknown path",
			path:    "/no-such-route",
			install: func(r chi.Router, h http.Handler) { r.NotFound(h.ServeHTTP) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stor := storage.NewMemoryStorage()
			t.Cleanup(func() { assert.NoError(t, stor.Close()) })
			srv, err := New(t.Context(), Config{
				Issuer:           "https://example.com",
				KeyProvider:      keys.NewGeneratingProvider(keys.DefaultAlgorithm),
				AllowedAudiences: []string{"https://mcp.example.com"},
				Upstreams:        []UpstreamConfig{{Name: "default", Type: UpstreamProviderTypeOAuth2, OAuth2Config: validUpstreamConfig()}},
			}, stor)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, srv.Close()) })

			router, ok := srv.Handler().(chi.Router)
			require.True(t, ok, "the auth server handler is expected to be a chi router")
			inner := &requestIDRecorder{}
			tt.install(router, inner)

			serveTwice(t, srv.Handler(), tt.path, "client-value")
			assertMintedIDs(t, inner.ids, "client-value")
		})
	}
}
