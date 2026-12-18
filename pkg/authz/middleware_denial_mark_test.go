// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// TestAuthzMiddleware_MarksPolicyDenial pins that a request the policy refuses
// marks the request's denial marker with reason policy_denied, and a method
// with no authorization rule with reason unsupported_method, so an audit
// middleware wrapping authorization records it as a refusal made here rather
// than an answer from the backend. An allowed request leaves the marker unset.
func TestAuthzMiddleware_MarksPolicyDenial(t *testing.T) {
	t.Parallel()

	authorizer, err := cedar.NewCedarAuthorizer(cedar.ConfigOptions{
		Policies:     []string{`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`},
		EntitiesJSON: `[]`,
	}, "")
	require.NoError(t, err)

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantMarker mcpparser.AuthzDenialMarker
	}{
		{
			name:       "Cedar policy denial",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calculator","arguments":{}}}`,
			wantStatus: http.StatusForbidden,
			wantMarker: mcpparser.AuthzDenialMarker{Denied: true, Reason: mcpparser.DenialReasonPolicyDenied},
		},
		{
			name:       "method denied by default is marked unsupported_method",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tasks/list"}`,
			wantStatus: http.StatusForbidden,
			wantMarker: mcpparser.AuthzDenialMarker{Denied: true, Reason: mcpparser.DenialReasonUnsupportedMethod},
		},
		{
			name:       "events request refused by policy is marked policy_denied",
			body:       `{"jsonrpc":"2.0","id":1,"method":"events/poll","params":{"name":"clock-tick"}}`,
			wantStatus: http.StatusForbidden,
			wantMarker: mcpparser.AuthzDenialMarker{Denied: true, Reason: mcpparser.DenialReasonPolicyDenied},
		},
		{
			name:       "allowed call",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{}}}`,
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			handler := mcpparser.ParsingMiddleware(Middleware(authorizer, next, nil))

			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			marker := &mcpparser.AuthzDenialMarker{}
			ctx := mcpparser.WithAuthzDenialMarker(req.Context(), marker)
			ctx = auth.WithIdentity(ctx, &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "test-user",
				Claims:  jwt.MapClaims{"sub": "test-user"},
			}})
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req.WithContext(ctx))

			require.Equal(t, tt.wantStatus, rr.Code, rr.Body.String())
			assert.Equal(t, tt.wantMarker, *marker)
		})
	}
}
