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

// TestRequestIDMiddleware_KeepsExistingID pins that a request whose context
// already carries an ID keeps it, even when the request also sends a different
// X-Request-Id header.
func TestRequestIDMiddleware_KeepsExistingID(t *testing.T) {
	t.Parallel()

	inner := &requestIDRecorder{}
	req := httptest.NewRequest(http.MethodGet, "/any", nil)
	req.Header.Set("X-Request-Id", "client-value")
	req = req.WithContext(coreaudit.ContextWithRequestID(req.Context(), "host-minted-id"))

	requestIDMiddleware(inner).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, []string{"host-minted-id"}, inner.ids)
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

			const inboundID = "client-value"
			for range 2 {
				req := httptest.NewRequest(http.MethodGet, tt.path, nil)
				req.Header.Set("X-Request-Id", inboundID)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				assert.Empty(t, rec.Header().Values("X-Request-Id"), "the request ID must not be returned to the client")
			}

			require.Len(t, inner.ids, 2)
			for _, id := range inner.ids {
				_, err := uuid.Parse(id)
				require.NoError(t, err, "request ID %q must be a UUID", id)
				assert.NotEqual(t, inboundID, id, "a client-sent X-Request-Id must not become the request ID")
			}
			assert.NotEqual(t, inner.ids[0], inner.ids[1], "two requests must get different IDs")
		})
	}
}
