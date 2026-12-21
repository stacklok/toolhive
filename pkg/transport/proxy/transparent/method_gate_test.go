// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package transparent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

func TestMethodGate(t *testing.T) {
	t.Parallel()

	const (
		postOnlyAllow  = "POST, OPTIONS"
		streamingAllow = "GET, HEAD, POST, DELETE, OPTIONS"
		legacySSEAllow = "GET, HEAD, POST, OPTIONS"
	)
	sse := types.TransportTypeSSE.String()
	streamable := types.TransportTypeStreamableHTTP.String()

	tests := []struct {
		name           string
		stateless      bool
		transportType  string
		protocolHeader string
		method         string
		// expectAllow is the Allow header of a rejected request; "" means the
		// request passes the gate.
		expectAllow string
	}{
		// stateless=true gates GET/HEAD/DELETE regardless of header
		{"stateless GET gated", true, "", "", http.MethodGet, postOnlyAllow},
		{"stateless HEAD gated", true, "", "", http.MethodHead, postOnlyAllow},
		{"stateless DELETE gated", true, "", "", http.MethodDelete, postOnlyAllow},
		{"stateless POST passes", true, "", "", http.MethodPost, ""},
		{"stateless with Modern header GET gated", true, "", mcp.MCPVersionModern, http.MethodGet, postOnlyAllow},
		{"stateless DELETE on sse gated", true, sse, "", http.MethodDelete, postOnlyAllow},
		{"stateless PATCH gated", true, "", "", http.MethodPatch, postOnlyAllow},

		// stateless=false, Modern header gates GET/HEAD/DELETE
		{"Modern header GET gated", false, "", mcp.MCPVersionModern, http.MethodGet, postOnlyAllow},
		{"Modern header HEAD gated", false, "", mcp.MCPVersionModern, http.MethodHead, postOnlyAllow},
		{"Modern header DELETE gated", false, "", mcp.MCPVersionModern, http.MethodDelete, postOnlyAllow},
		{"Modern header POST passes", false, "", mcp.MCPVersionModern, http.MethodPost, ""},
		{"Modern header DELETE on streamable-http gated", false, streamable, mcp.MCPVersionModern, http.MethodDelete, postOnlyAllow},

		// stateless=false, no/other header: the allowlisted methods pass
		{"legacy GET passes", false, "", "", http.MethodGet, ""},
		{"legacy HEAD passes", false, "", "", http.MethodHead, ""},
		{"legacy DELETE passes", false, "", "", http.MethodDelete, ""},
		{"legacy POST passes", false, "", "", http.MethodPost, ""},
		{"legacy OPTIONS passes", false, "", "", http.MethodOptions, ""},
		{"other header GET passes", false, "", "2025-11-25", http.MethodGet, ""},

		// Methods outside the allowlist are rejected, matched case-sensitively
		{"lower-case get rejected", false, "", "", "get", streamingAllow},
		{"lower-case get on sse rejected", false, sse, "", "get", legacySSEAllow},
		{"PATCH rejected", false, "", "", http.MethodPatch, streamingAllow},
		{"PUT rejected", false, streamable, "", http.MethodPut, streamingAllow},
		{"PUT on sse rejected", false, sse, "", http.MethodPut, legacySSEAllow},

		// Legacy SSE has no DELETE; streamable HTTP keeps it
		{"DELETE on sse rejected", false, sse, "", http.MethodDelete, legacySSEAllow},
		{"DELETE on streamable-http passes", false, streamable, "", http.MethodDelete, ""},
		{"GET on sse passes", false, sse, "", http.MethodGet, ""},
		{"POST on sse passes", false, sse, "", http.MethodPost, ""},
		{"OPTIONS on sse passes", false, sse, "", http.MethodOptions, ""},
		{"HEAD on sse passes", false, sse, "", http.MethodHead, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotBody string
			reached := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				body, _ := io.ReadAll(r.Body)
				gotBody = string(body)
				w.WriteHeader(http.StatusOK)
			})

			p := &TransparentProxy{stateless: tc.stateless, transportType: tc.transportType}
			handler := p.methodGate(inner)
			rec := httptest.NewRecorder()

			var body string
			if tc.method == http.MethodPost {
				body = "request-body-payload"
			}
			req := httptest.NewRequest(tc.method, "/", strings.NewReader(body))
			if tc.protocolHeader != "" {
				req.Header.Set("MCP-Protocol-Version", tc.protocolHeader)
			}

			handler.ServeHTTP(rec, req)

			if tc.expectAllow != "" {
				assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
				assert.Equal(t, tc.expectAllow, rec.Header().Get("Allow"))
				assert.False(t, reached, "a rejected request must not reach the next handler")
				return
			}
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.True(t, reached, "an allowed request must reach the next handler")
			if tc.method == http.MethodPost {
				require.Equal(t, body, gotBody, "POST body must reach next handler intact")
			}
		})
	}
}
