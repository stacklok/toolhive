// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
	typesmocks "github.com/stacklok/toolhive/pkg/transport/types/mocks"
)

// TestStripAuthMiddleware covers the strip-auth middleware end to end: the
// factory registers it on the runner under the config type, the handler
// removes every client credential header (Authorization, Cookie,
// Proxy-Authorization) while passing unrelated headers through, and Close is
// a no-op.
func TestStripAuthMiddleware(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	var registered types.Middleware
	mockRunner := typesmocks.NewMockMiddlewareRunner(ctrl)
	mockRunner.EXPECT().AddMiddleware(StripAuthMiddlewareName, gomock.Any()).Do(func(_ string, mw types.Middleware) {
		registered = mw
	})

	mwConfig, err := types.NewMiddlewareConfig(StripAuthMiddlewareName, struct{}{})
	require.NoError(t, err)
	require.NoError(t, CreateStripAuthMiddleware(mwConfig, mockRunner))
	require.NotNil(t, registered)

	var captured *http.Request
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer toolhive-jwt")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("Proxy-Authorization", "Basic Zm9vOmJhcg==")
	req.Header.Set("X-Custom", "kept")
	rec := httptest.NewRecorder()

	registered.Handler()(next).ServeHTTP(rec, req)

	require.NotNil(t, captured)
	for _, h := range clientCredentialHeaders {
		assert.Empty(t, captured.Header.Get(h), "%s must be stripped before reaching the backend", h)
	}
	assert.Equal(t, "kept", captured.Header.Get("X-Custom"), "unrelated headers must pass through")
	assert.Equal(t, http.StatusNoContent, rec.Code)

	assert.NoError(t, registered.Close())
}

// TestStripAuthMiddlewareRefusesEventsWebhook pins the MCP Events rule on a
// workload that strips client credentials: the backend cannot tell callers
// apart, so in the chain strip-auth -> mcp.ParsingMiddleware an events/subscribe
// is refused with Forbidden (-32024) and never reaches the backend handler,
// while any other method is forwarded with its credentials removed.
func TestStripAuthMiddlewareRefusesEventsWebhook(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		body        string
		wantForward bool
		wantStatus  int
	}{
		{
			name: "events/subscribe is refused",
			body: `{"jsonrpc":"2.0","id":"sub-1","method":"events/subscribe",` +
				`"params":{"name":"clock-tick","delivery":{"mode":"webhook","url":"https://hook.example","secret":"s"}}}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "events/unsubscribe is refused",
			body:       `{"jsonrpc":"2.0","id":"sub-1","method":"events/unsubscribe","params":{"name":"clock-tick"}}`,
			wantStatus: http.StatusOK,
		},
		{
			name:        "tools/call is forwarded",
			body:        `{"jsonrpc":"2.0","id":"sub-1","method":"tools/call","params":{"name":"echo"}}`,
			wantForward: true,
			wantStatus:  http.StatusNoContent,
		},
		{
			name:        "events/poll is forwarded",
			body:        `{"jsonrpc":"2.0","id":"sub-1","method":"events/poll","params":{"name":"clock-tick"}}`,
			wantForward: true,
			wantStatus:  http.StatusNoContent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var captured *http.Request
			backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				captured = r
				w.WriteHeader(http.StatusNoContent)
			})
			chain := (&StripAuthMiddleware{}).Handler()(mcp.ParsingMiddleware(backend))

			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer toolhive-jwt")
			rec := httptest.NewRecorder()
			chain.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
			if tt.wantForward {
				require.NotNil(t, captured, "the request must reach the backend handler")
				assert.Empty(t, captured.Header.Get("Authorization"), "Authorization must be stripped")
				return
			}

			assert.Nil(t, captured, "a refused events webhook request must never reach the backend handler")
			var got struct {
				ID    string `json:"id"`
				Error *struct {
					Code int64 `json:"code"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got), "body: %s", rec.Body.String())
			assert.Equal(t, "sub-1", got.ID)
			require.NotNil(t, got.Error)
			assert.Equal(t, mcp.CodeEventsForbidden, got.Error.Code)
		})
	}
}
