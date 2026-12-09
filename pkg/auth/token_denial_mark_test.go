// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
)

// withDenialMarker returns r carrying an empty mcp.AuthzDenialMarker, as an
// audit middleware wrapping the validator injects one, and the marker.
func withDenialMarker(r *http.Request) (*http.Request, *mcp.AuthzDenialMarker) {
	marker := &mcp.AuthzDenialMarker{}
	return r.WithContext(mcp.WithAuthzDenialMarker(r.Context(), marker)), marker
}

// TestMiddleware_Marks401AsInvalidToken pins that a 401 the validator answers
// marks the request as refused with reason invalid_token, so an audit
// middleware wrapping the validator records it as a refusal made here. The
// upstream-credential 401s are pinned in TestMiddleware_UpstreamTokenEnrichment.
func TestMiddleware_Marks401AsInvalidToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		authorization string
	}{
		{name: "no Authorization header"},
		{name: "wrong scheme", authorization: "Basic Zm9vOmJhcg=="},
		{name: "token the validator does not accept", authorization: "Bearer not-a-jwt"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tv := &TokenValidator{
				issuer:   issuer,
				jwksURL:  "https://placeholder/jwks", // no lazy OIDC discovery
				registry: NewRegistry(),
			}
			nextCalled := false
			handler := tv.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))

			req, marker := withDenialMarker(httptest.NewRequest(http.MethodGet, "/", nil))
			if tt.authorization != "" {
				req.Header.Set("Authorization", tt.authorization)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusUnauthorized, rr.Code)
			assert.False(t, nextCalled)
			assert.Equal(t, mcp.AuthzDenialMarker{Denied: true, Reason: mcp.DenialReasonInvalidToken}, *marker)
		})
	}
}
