// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/mcp"
)

// deliverySecret is the webhook signing secret the tests send; it must never
// appear in an audit record.
const deliverySecret = "whsec-s3cr3t-sentinel"

// auditRequestBody serves body through the audit middleware, with the MCP
// parser inside it as in production, and returns the audit log and the
// decoded events.
func auditRequestBody(t *testing.T, cfg *Config, body string) (string, []map[string]any) {
	t.Helper()
	auditor, logBuf := newBufferAuditorWithConfig(t, cfg)
	handler := mcp.ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	auditor.Middleware(handler).ServeHTTP(httptest.NewRecorder(), req)
	log := logBuf.String()
	return log, decodeAuditEvents(t, logBuf)
}

// TestMiddlewareRedactsDeliverySecret pins that params.delivery.secret is
// replaced by [REDACTED] in captured request data, whatever the method, with
// member names matched case-insensitively and in every element of a batch,
// and that nothing else in the body is touched.
func TestMiddlewareRedactsDeliverySecret(t *testing.T) {
	t.Parallel()

	withData := &Config{Component: "test", IncludeRequestData: true, MaxDataSize: 4096}

	tests := []struct {
		name string
		cfg  *Config
		body string
		// wantRequest is the expected data.request; nil means no data member.
		wantRequest any
	}{
		{
			name: "events/subscribe",
			cfg:  withData,
			body: `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":{"name":"clock-tick",` +
				`"delivery":{"mode":"webhook","url":"https://hook.example","secret":"` + deliverySecret + `"}}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(1), "method": "events/subscribe",
				"params": map[string]any{"name": "clock-tick",
					"delivery": map[string]any{"mode": "webhook", "url": "https://hook.example", "secret": "[REDACTED]"}}},
		},
		{
			name: "events/unsubscribe",
			cfg:  withData,
			body: `{"jsonrpc":"2.0","id":2,"method":"events/unsubscribe","params":{"name":"clock-tick",` +
				`"delivery":{"url":"https://hook.example","secret":"` + deliverySecret + `"}}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(2), "method": "events/unsubscribe",
				"params": map[string]any{"name": "clock-tick",
					"delivery": map[string]any{"url": "https://hook.example", "secret": "[REDACTED]"}}},
		},
		{
			name: "member names matched case-insensitively",
			cfg:  withData,
			body: `{"jsonrpc":"2.0","id":3,"method":"events/subscribe","Params":{"name":"clock-tick",` +
				`"DELIVERY":{"Secret":"` + deliverySecret + `"}}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(3), "method": "events/subscribe",
				"Params": map[string]any{"name": "clock-tick", "DELIVERY": map[string]any{"Secret": "[REDACTED]"}}},
		},
		{
			name: "member name aliases a lenient decoder accepts",
			cfg:  withData,
			body: `{"jsonrpc":"2.0","id":8,"method":"events/subscribe","_params":{"name":"clock-tick",` +
				`"de-livery":{"secret\u0000":"` + deliverySecret + `","sec_ret":"` + deliverySecret + `"}}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(8), "method": "events/subscribe",
				"_params": map[string]any{"name": "clock-tick",
					"de-livery": map[string]any{"secret\u0000": "[REDACTED]", "sec_ret": "[REDACTED]"}}},
		},
		{
			name: "every element of a batch",
			cfg:  withData,
			body: `[{"jsonrpc":"2.0","id":4,"method":"events/subscribe","params":{"name":"a","delivery":{"secret":"` +
				deliverySecret + `"}}},{"jsonrpc":"2.0","id":5,"method":"events/unsubscribe","params":{"name":"b",` +
				`"delivery":{"secret":"` + deliverySecret + `"}}}]`,
			wantRequest: []any{
				map[string]any{"jsonrpc": "2.0", "id": float64(4), "method": "events/subscribe",
					"params": map[string]any{"name": "a", "delivery": map[string]any{"secret": "[REDACTED]"}}},
				map[string]any{"jsonrpc": "2.0", "id": float64(5), "method": "events/unsubscribe",
					"params": map[string]any{"name": "b", "delivery": map[string]any{"secret": "[REDACTED]"}}},
			},
		},
		{
			name: "any method naming the member",
			cfg:  withData,
			body: `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"t","delivery":{"secret":"` +
				deliverySecret + `"}}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(6), "method": "tools/call",
				"params": map[string]any{"name": "t", "delivery": map[string]any{"secret": "[REDACTED]"}}},
		},
		{
			name: "request data not captured",
			cfg:  &Config{Component: "test"},
			body: `{"jsonrpc":"2.0","id":7,"method":"events/subscribe","params":{"name":"clock-tick",` +
				`"delivery":{"secret":"` + deliverySecret + `"}}}`,
			wantRequest: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			log, events := auditRequestBody(t, tt.cfg, tt.body)

			require.Len(t, events, 1)
			assert.NotContains(t, log, deliverySecret, "no audit record may carry the delivery secret")
			if tt.wantRequest == nil {
				assert.NotContains(t, events[0], "data")
				return
			}
			data, ok := events[0]["data"].(map[string]any)
			require.True(t, ok, "the record must carry the request data")
			assert.Equal(t, tt.wantRequest, data["request"])
		})
	}
}

// TestMiddlewareRedactsOnlyDeliverySecret pins the redaction scope: a secret
// anywhere other than params.delivery.secret, or a delivery that is not an
// object, is recorded as sent.
func TestMiddlewareRedactsOnlyDeliverySecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		body        string
		wantRequest map[string]any
	}{
		{
			name: "secret directly under params",
			body: `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":{"name":"a","secret":"kept"}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(1), "method": "events/subscribe",
				"params": map[string]any{"name": "a", "secret": "kept"}},
		},
		{
			name: "delivery outside params",
			body: `{"jsonrpc":"2.0","id":2,"method":"events/subscribe","params":{"name":"a"},"delivery":{"secret":"kept"}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(2), "method": "events/subscribe",
				"params": map[string]any{"name": "a"}, "delivery": map[string]any{"secret": "kept"}},
		},
		{
			name: "delivery is not an object",
			body: `{"jsonrpc":"2.0","id":3,"method":"events/subscribe","params":{"name":"a","delivery":"kept"}}`,
			wantRequest: map[string]any{"jsonrpc": "2.0", "id": float64(3), "method": "events/subscribe",
				"params": map[string]any{"name": "a", "delivery": "kept"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, events := auditRequestBody(t, &Config{Component: "test", IncludeRequestData: true, MaxDataSize: 4096}, tt.body)

			require.Len(t, events, 1)
			data, ok := events[0]["data"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantRequest, data["request"])
		})
	}
}

// TestMiddlewareRedactsDeliverySecretInUndecodableBody pins that the secret is
// kept out of the record when encoding/json cannot decode the captured body as
// sent. A leading UTF-8 BOM, which the parser strips before forwarding the
// subscription to the backend, is stripped here too, so the request is
// recorded decoded and redacted. A body that still does not decode is replaced
// by a marker when it contains a '{' (it may hold a JSON object, and so a
// secret, that redaction cannot reach), and kept as sent otherwise.
func TestMiddlewareRedactsDeliverySecretInUndecodableBody(t *testing.T) {
	t.Parallel()

	subscribe := `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":{"name":"clock-tick",` +
		`"delivery":{"url":"https://hook.example","secret":"` + deliverySecret + `"}`

	redacted := map[string]any{"jsonrpc": "2.0", "id": float64(1), "method": "events/subscribe",
		"params": map[string]any{"name": "clock-tick",
			"delivery": map[string]any{"url": "https://hook.example", "secret": "[REDACTED]"}}}

	tests := []struct {
		name        string
		body        string
		wantRequest any
	}{
		{
			name:        "leading UTF-8 BOM, forwarded to the backend, is decoded and redacted",
			body:        "\xEF\xBB\xBF" + subscribe + `}}`,
			wantRequest: redacted,
		},
		{
			name:        "number out of float64 range, refused by the parser, is omitted",
			body:        subscribe + `,"_meta":{"n":1e1000}}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "truncated JSON, refused by the parser, is omitted",
			body:        subscribe + `}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "case-folded member name in an undecodable body is omitted",
			body:        `{"method":"events/subscribe","params":{"delivery":{"SeCrEt":"` + deliverySecret + `"}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "escaped member name in an undecodable body is omitted",
			body:        `{"method":"events/subscribe","params":{"delivery":{"\u0073ecret":"` + deliverySecret + `"}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "Unicode case-folded member name in an undecodable body is omitted",
			body:        `{"method":"events/subscribe","params":{"delivery":{"\u017fecret":"` + deliverySecret + `"}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "body after a prefix is omitted",
			body:        "x" + subscribe + `}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "body after a second byte order mark is omitted",
			body:        "\xEF\xBB\xBF\xEF\xBB\xBF" + subscribe + `}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "body after a form feed is omitted",
			body:        "\f" + subscribe + `}}`,
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "UTF-16BE body is omitted",
			body:        utf16BE(subscribe + `}}`),
			wantRequest: undecodableRequestPlaceholder,
		},
		{
			name:        "non-JSON body is kept as sent",
			body:        `plain text, not a JSON-RPC request`,
			wantRequest: `plain text, not a JSON-RPC request`,
		},
		{
			name:        "undecodable JSON-like body without a secret member is omitted too",
			body:        `{"method":"events/poll","params":{"name":"clock-tick"}`,
			wantRequest: undecodableRequestPlaceholder,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			log, events := auditRequestBody(t, &Config{Component: "test", IncludeRequestData: true, MaxDataSize: 4096}, tt.body)

			require.Len(t, events, 1)
			assert.NotContains(t, log, deliverySecret, "no audit record may carry the delivery secret")
			data, ok := events[0]["data"].(map[string]any)
			require.True(t, ok, "the record must carry the request data")
			assert.Equal(t, tt.wantRequest, data["request"])
		})
	}
}

// utf16BE encodes an ASCII string as UTF-16BE, which encoding/json does not decode.
func utf16BE(s string) string {
	out := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		out = append(out, 0, s[i])
	}
	return string(out)
}
