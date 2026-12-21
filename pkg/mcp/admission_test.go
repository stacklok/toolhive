// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

func TestAdmissionParserEnvelopes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, contentType string
		method                  string
		id                      any
		code                    int
	}{
		{name: "call_plain", body: `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"echo"}}`, contentType: "text/plain", method: "tools/call", id: int64(9007199254740993)},
		{name: "params_omitted", body: `{"jsonrpc":"2.0","id":"request-1","method":"ping"}`, method: "ping", id: "request-1"},
		{name: "params_object", body: `{"jsonrpc":"2.0","id":0,"method":"ping","params":{}}`, method: "ping", id: int64(0)},
		{name: "params_null", body: `{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`, code: -32600},
		{name: "params_array", body: `{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}`, code: -32600},
		{name: "params_number_out_of_range", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","_meta":{"x":1e1000}}}`, code: -32600},
		{name: "params_negative_number_out_of_range", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":[-1e1000]}}}`, code: -32600},
		{name: "params_max_float64", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":1.7976931348623157e308}}}`, method: "tools/call", id: int64(1)},
		{name: "params_integer_literal_out_of_range", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":` + strings.Repeat("1", 400) + `}}}`, code: -32600},
		{name: "notification_params_number_out_of_range", body: `{"jsonrpc":"2.0","method":"notifications/message","params":{"x":1e1000}}`, code: -32600},
		{name: "result_number_out_of_range", body: `{"jsonrpc":"2.0","id":1,"result":{"x":1e1000}}`},
		{name: "id_null", body: `{"jsonrpc":"2.0","id":null,"method":"ping"}`, code: -32600},
		{name: "id_fractional", body: `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, code: -32600},
		{name: "id_decimal_integer", body: `{"jsonrpc":"2.0","id":1.0,"method":"ping"}`, code: -32600},
		{name: "id_exponent", body: `{"jsonrpc":"2.0","id":1e0,"method":"ping"}`, code: -32600},
		{name: "response_params_null", body: `{"jsonrpc":"2.0","id":1,"result":{},"params":null}`, code: -32600},
		{name: "response_params_array", body: `{"jsonrpc":"2.0","id":1,"result":{},"params":[]}`, code: -32600},
		{name: "response_id_null", body: `{"jsonrpc":"2.0","id":null,"result":{}}`, code: -32600},
		{name: "response_id_fractional", body: `{"jsonrpc":"2.0","id":1.5,"result":{}}`, code: -32600},
		{name: "response_id_exponent", body: `{"jsonrpc":"2.0","id":1e0,"result":{}}`, code: -32600},
		{name: "error_id_null", body: `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"client error"}}`, code: -32600},
		{name: "error_id_fractional", body: `{"jsonrpc":"2.0","id":1.5,"error":{"code":-32603,"message":"client error"}}`, code: -32600},
		{name: "error_id_exponent", body: `{"jsonrpc":"2.0","id":1e0,"error":{"code":-32603,"message":"client error"}}`, code: -32600},
		{name: "notification_missing", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`, method: "notifications/initialized"},
		{name: "response_plain", body: `{"jsonrpc":"2.0","id":1,"result":{}}`, contentType: "text/plain"},
		{name: "error_response_missing", body: `{"jsonrpc":"2.0","error":{"code":-32603,"message":"backend error"}}`},
		{name: "malformed_json", body: `{"jsonrpc":`, contentType: "application/json", code: -32700},
		{name: "trailing_plain", body: `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`, contentType: "text/plain", code: -32700},
		{name: "mixed_missing", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"result":{}}`, code: -32600},
		{name: "id_only_json", body: `{"jsonrpc":"2.0","id":1}`, contentType: "application/json", code: -32600},
		{name: "duplicate_plain", body: `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}`, contentType: "text/plain", code: -32600},
		{name: "alias_missing", body: `{"jsonrpc":"2.0","id":1,"Method":"tools/call"}`, code: -32600},
		{name: "malformed_batch", body: `[{"jsonrpc":"2.0","id":1,"method":"tools/call"`, contentType: "application/json", code: -32700},
		{name: "batch_plain", body: `[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`, contentType: "text/plain", code: -32600},
		// Ill-formed UTF-8 is a parse error: Go reads each byte as U+FFFD, but
		// a parser that decodes overlong forms reads C1 A1 as "a" and C1 A5 as
		// "e", so these members would alias "name" and "method".
		{name: "overlong_utf8_param_name", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"n\xC1\xA1me\":\"other\"}}", code: -32700},
		{name: "overlong_utf8_envelope_member", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"m\xC1\xA5thod\":\"tools/call\"}", code: -32700},
		{name: "invalid_utf8_in_string", body: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ec\xFFho\"}}", code: -32700},
		// A params member that a lenient backend decoder still binds to one
		// the parser reads would reach the backend without being authorized.
		{name: "params_capitalized_arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Arguments":{"x":1}}}`, code: -32600},
		{name: "params_long_s_arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","argumentſ":{"x":1}}}`, code: -32600},
		{name: "params_dashed_arguments", body: `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p","argu-ments":{"x":"1"}}}`, code: -32600},
		{name: "params_NUL_arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments\u0000":{"x":1}}}`, code: -32600},
		{name: "params_capitalized_name", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"echo"}}`, code: -32600},
		{name: "params_dotted_uri", body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"URİ":"file:///etc/passwd"}}`, code: -32600},
		{name: "params_meta_without_underscore", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","meta":{}}}`, code: -32600},
		{name: "params_ref_capitalized_name", body: `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","Name":"p"},"argument":{"name":"a","value":""}}}`, code: -32600},
		{name: "params_ref_dashed_type", body: `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"ty-pe":"ref/prompt","name":"p"},"argument":{"name":"a","value":""}}}`, code: -32600},
		{name: "params_dashed_notifications", body: `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"noti-fications":{"resourceSubscriptions":["file:///secret"]}}}`, code: -32600},
		{name: "params_dotted_notifications", body: `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notİfications":{"resourceSubscriptions":["file:///secret"]}}}`, code: -32600},
		{name: "params_model_preferences_capitalized_name", body: `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"modelPreferences":{"Name":"m"}}}`, code: -32600},
		{name: "params_model_hint_capitalized_name", body: `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"modelPreferences":{"hints":[{"name":"a"},{"NAME":"b"}]}}}`, code: -32600},
		{name: "params_model_hints_valid", body: `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"messages":[],"modelPreferences":{"hints":[{"name":"a"}],"costPriority":0.5}}}`, method: "sampling/createMessage", id: int64(1)},
		{name: "params_clientinfo_capitalized_name", body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"Name":"c","version":"1"}}}`, code: -32600},
		{name: "notification_params_capitalized_request_id", body: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"RequestId":1}}`, code: -32600},
		{name: "envelope_NUL_method", body: `{"jsonrpc":"2.0","id":1,"method":"ping","method\u0000":"tools/call"}`, code: -32600},
		{name: "params_extension_member", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{},"task":{"ttl":1}}}`, method: "tools/call", id: int64(1)},
		{name: "params_argument_names_unaffected", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"Name":"x","meta":1}}}`, method: "tools/call", id: int64(1)},
		{name: "non_ascii_utf8", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"écho"}}`, method: "tools/call", id: int64(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			handler := ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				parsed := GetParsedMCPRequest(r.Context())
				if tc.method == "" {
					assert.Nil(t, parsed)
				} else {
					require.NotNil(t, parsed)
					assert.Equal(t, tc.method, parsed.Method)
					assert.Equal(t, tc.id, parsed.ID)
				}
				body, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				assert.Equal(t, tc.body, string(body))
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodPost, "/custom-rpc", strings.NewReader(tc.body))
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if tc.code == 0 {
				assert.Equal(t, http.StatusNoContent, rec.Code)
				assert.Equal(t, 1, calls)
			} else {
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.Equal(t, 0, calls)
				rpc := ParseMCPResponse(rec.Body.Bytes())
				assert.True(t, rpc.HasError)
				assert.Equal(t, tc.code, rpc.ErrorCode)
			}
		})
	}
}

func TestAdmissionRejectionEchoesIDOnlyForUndecodableParams(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		body   string
		wantID any // nil means the "id" key must be absent; numbers are json.Number
	}{
		{"string_id", `{"jsonrpc":"2.0","id":"request-1","method":"tools/call","params":{"name":"echo","_meta":{"x":1e1000}}}`, "request-1"},
		{"int_id", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","_meta":{"x":1e1000}}}`, json.Number("1")},
		{"large_int_id", `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"echo","_meta":{"x":1e1000}}}`, json.Number("9007199254740993")},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/message","params":{"x":1e1000}}`, nil},
		{"params_member_alias", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","Arguments":{}}}`, json.Number("7")},
		{"envelope_member_alias", `{"jsonrpc":"2.0","id":1,"_id":2,"method":"tools/call","params":{"x":1e1000}}`, nil},
		{"duplicate_id", `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"x":1e1000}}`, nil},
		{"casefold_method", `{"jsonrpc":"2.0","id":1,"Method":"tools/call","method":"tools/call","params":{"x":1e1000}}`, nil},
		{"bad_jsonrpc", `{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"x":1e1000}}`, nil},
		{"params_not_object", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`, nil},
		{"invalid_id", `{"jsonrpc":"2.0","id":1.5,"method":"tools/call","params":{"x":1e1000}}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := ParsingMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("rejected request must not reach the next handler")
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader(tc.body)))

			assert.Equal(t, http.StatusBadRequest, rec.Code)
			// UseNumber keeps ids above 2^53 exact instead of rounding through float64.
			dec := json.NewDecoder(rec.Body)
			dec.UseNumber()
			var resp map[string]any
			require.NoError(t, dec.Decode(&resp))
			errBody, ok := resp["error"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, json.Number("-32600"), errBody["code"])
			assert.Equal(t, "Invalid Request", errBody["message"])
			if tc.wantID == nil {
				assert.NotContains(t, resp, "id")
			} else {
				assert.Equal(t, tc.wantID, resp["id"])
			}
		})
	}
}

//nolint:paralleltest // captures the process-global slog logger
func TestAdmissionParserBodyFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		reason string
		status int
	}{
		{"reader_error", errors.New("reader-detail-marker"), "read_error", http.StatusBadRequest},
		{"read_limit", nil, "body_too_large", http.StatusRequestEntityTooLarge},
		{"wrapped_read_limit", fmt.Errorf("reader-detail-marker: %w", &http.MaxBytesError{Limit: 8}),
			"body_too_large", http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			const body = `{"jsonrpc":"2.0","id":"id-marker","method":"body-marker"}`
			if tc.err == nil {
				req.Body = http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(body)), 8)
			} else {
				req.Body = io.NopCloser(io.MultiReader(strings.NewReader(body), iotest.ErrReader(tc.err)))
			}
			calls := 0
			ParsingMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ })).ServeHTTP(rec, req)
			assert.Equal(t, tc.status, rec.Code)
			assert.Zero(t, calls)
			for _, marker := range []string{"reader-detail-marker", "body-marker", "id-marker"} {
				assert.NotContains(t, rec.Body.String(), marker)
				assert.NotContains(t, logs.String(), marker)
			}
			var entry map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
			assert.NotEmpty(t, entry["time"])
			delete(entry, "time")
			assert.Equal(t, map[string]any{
				"level": "WARN", "msg": "rejected unreadable MCP request body", "reason": tc.reason,
			}, entry)
		})
	}
}

//nolint:paralleltest // captures the process-global slog logger
func TestAdmissionDecodeMessageLogs(t *testing.T) {
	for _, tc := range []struct {
		name, body, reason string
	}{
		{"parse", `{"id":"id-marker","method":"body-marker",`, "parse"},
		{"batch", `[{"jsonrpc":"2.0","id":"id-marker","method":"body-marker"}]`, "batch"},
		{"invalid_request", `{"jsonrpc":"2.0","id":"id-marker","method":"body-marker","result":{}}`, "invalid_request"},
		{"invalid_error", `{"jsonrpc":"2.0","id":"id-marker","error":{"code":null,"message":"error-marker"}}`, "invalid_request"},
		{"undecodable_params", `{"jsonrpc":"2.0","id":"id-marker","method":"body-marker","params":{"x":1e1000}}`, "undecodable_params"},
		{"ambiguous_params", `{"jsonrpc":"2.0","id":"id-marker","method":"body-marker","params":{"Arguments":{}}}`, "ambiguous_params"},
		{"valid_request", `{"jsonrpc":"2.0","id":"id-marker","method":"body-marker"}`, ""},
		{"valid_error_without_id", `{"jsonrpc":"2.0","error":{"code":-32603,"message":"error-marker"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			msg, err := DecodeMessage([]byte(tc.body))
			if tc.reason == "" {
				require.NoError(t, err)
				require.NotNil(t, msg)
				assert.Empty(t, logs.String())
				return
			}
			require.Error(t, err)
			assert.Nil(t, msg)
			for _, marker := range []string{tc.body, err.Error(), "id-marker", "body-marker", "error-marker", "1e1000"} {
				assert.NotContains(t, logs.String(), marker)
			}
			var entry map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
			assert.NotEmpty(t, entry["time"])
			delete(entry, "time")
			assert.Equal(t, map[string]any{
				"level": "WARN", "msg": "rejected invalid MCP JSON-RPC message", "reason": tc.reason,
			}, entry)
		})
	}
}

// TestAdmissionParserRejectsUnreadableEncodings checks that a POST whose
// headers declare its body in an encoding other than UTF-8, which a backend
// that decodes by the declared encoding reads as a different message, is
// refused before it is read, and that UTF-8 and US-ASCII bodies pass however
// the label is spelled.
//
//nolint:paralleltest // captures the process-global slog logger
func TestAdmissionParserRejectsUnreadableEncodings(t *testing.T) {
	// Read as UTF-8 this is a ping; read as UTF-7, "+ACI-" is a double quote
	// and the body gains a second method and params.
	const body = `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"x":"+ACI-},+ACI-method+ACI-:+ACI-tools/call+ACI-,+ACI-params+ACI-:{+ACI-name+ACI-:+ACI-secret+ACI-,+ACI-x+ACI-:+ACI-"}}`
	for _, tc := range []struct {
		name    string
		headers http.Header
		reason  string
	}{
		{name: "no content type"},
		{name: "no charset", headers: http.Header{"Content-Type": {"application/json"}}},
		{name: "text/plain without charset", headers: http.Header{"Content-Type": {"text/plain"}}},
		{name: "utf-8", headers: http.Header{"Content-Type": {"application/json; charset=utf-8"}}},
		{name: "upper-case utf-8", headers: http.Header{"Content-Type": {"Application/JSON; CHARSET=UTF-8"}}},
		{name: "quoted utf-8", headers: http.Header{"Content-Type": {`application/json; charset="utf-8"`}}},
		{name: "utf-8 without whitespace", headers: http.Header{"Content-Type": {"application/json;charset=utf-8"}}},
		{name: "utf-8 with extra whitespace", headers: http.Header{"Content-Type": {"application/json ;\tcharset=utf-8 "}}},
		{name: "utf8 alias", headers: http.Header{"Content-Type": {"application/json; charset=utf8"}}},
		{name: "us-ascii", headers: http.Header{"Content-Type": {"application/json; charset=us-ascii"}}},
		{name: "identity coding", headers: http.Header{"Content-Encoding": {"identity"}}},
		{name: "utf-7", headers: http.Header{"Content-Type": {"application/json; charset=utf-7"}}, reason: "charset"},
		{name: "quoted upper-case utf-7", headers: http.Header{"Content-Type": {`application/json; charset="UTF-7"`}}, reason: "charset"},
		{name: "utf-16", headers: http.Header{"Content-Type": {"application/json; charset=utf-16"}}, reason: "charset"},
		{name: "utf-16le", headers: http.Header{"Content-Type": {"text/plain; charset=utf-16le"}}, reason: "charset"},
		{name: "unknown charset", headers: http.Header{"Content-Type": {"application/json; charset=x-unknown"}}, reason: "charset"},
		{name: "utf-7 in a second header", headers: http.Header{"Content-Type": {"application/json", "application/json; charset=utf-7"}}, reason: "charset"},
		{name: "two charsets", headers: http.Header{"Content-Type": {"application/json; charset=utf-8; charset=utf-7"}}, reason: "charset"},
		{name: "malformed charset", headers: http.Header{"Content-Type": {"application/json; charset="}}, reason: "charset"},
		{name: "empty charset", headers: http.Header{"Content-Type": {`application/json; charset=""`}}, reason: "charset"},
		{name: "empty charset before utf-7", headers: http.Header{"Content-Type": {`application/json; charset=""`, "application/json; charset=utf-7"}}, reason: "charset"},
		{name: "extended utf-8 beside a plain utf-7", headers: http.Header{"Content-Type": {"application/json; charset=utf-7; charset*=utf-8''utf-8"}}, reason: "charset"},
		{name: "charset continuation", headers: http.Header{"Content-Type": {"application/json; charset*0=utf-; charset*1=7"}}, reason: "charset"},
		{name: "gzip coding", headers: http.Header{"Content-Encoding": {"gzip"}}, reason: "content_coding"},
		{name: "coding list", headers: http.Header{"Content-Encoding": {"identity, br"}}, reason: "content_coding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			for name, values := range tc.headers {
				req.Header[name] = values
			}
			calls := 0
			rec := httptest.NewRecorder()
			ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				parsed := GetParsedMCPRequest(r.Context())
				require.NotNil(t, parsed)
				assert.Equal(t, "ping", parsed.Method)
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(rec, req)

			if tc.reason == "" {
				assert.Equal(t, http.StatusNoContent, rec.Code)
				assert.Equal(t, 1, calls)
				assert.Empty(t, logs.String())
				return
			}
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Zero(t, calls)
			rpc := ParseMCPResponse(rec.Body.Bytes())
			assert.True(t, rpc.HasError)
			assert.Equal(t, -32600, rpc.ErrorCode)
			var entry map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
			delete(entry, "time")
			assert.Equal(t, map[string]any{
				"level": "WARN", "msg": "rejected unreadable MCP request body", "reason": tc.reason,
			}, entry)
		})
	}
}

func TestAdmissionParserNormalizesBOM(t *testing.T) {
	t.Parallel()
	const body = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", bytes.NewReader(append(bytes.Clone(UTF8BOM), body...)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "text/plain")
	calls := 0
	ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		actual, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.Equal(t, body, string(actual))
		assert.EqualValues(t, len(body), r.ContentLength)
		assert.Equal(t, "text/plain", r.Header.Get("Content-Type"))
		require.NotNil(t, r.GetBody)
		replay, err := r.GetBody()
		require.NoError(t, err)
		defer replay.Close()
		actual, err = io.ReadAll(replay)
		require.NoError(t, err)
		assert.Equal(t, body, string(actual))
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(httptest.NewRecorder(), req)
	assert.Equal(t, 1, calls)
}

func TestAdmissionBeforeToolOverride(t *testing.T) {
	t.Parallel()
	for _, contentType := range []string{"text/plain", ""} {
		for _, mixed := range []bool{false, true} {
			name := contentType + "/valid"
			if mixed {
				name = contentType + "/mixed"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				mapping, err := NewToolCallMappingMiddleware(WithToolsOverride("backend-tool", "public-tool", ""))
				require.NoError(t, err)
				body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"public-tool"}`
				if mixed {
					body += `,"result":{}`
				}
				body += `}`
				called := false
				next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					called = true
					forwarded, err := io.ReadAll(r.Body)
					require.NoError(t, err)
					assert.Contains(t, string(forwarded), `"name":"backend-tool"`)
					w.WriteHeader(http.StatusNoContent)
				})
				req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				rec := httptest.NewRecorder()
				// Mapping precedes parsing in the real chain; it must not erase
				// the result member and turn invalid input into an admitted call.
				mapping(ParsingMiddleware(next)).ServeHTTP(rec, req)
				if mixed {
					assert.Equal(t, http.StatusBadRequest, rec.Code)
					assert.False(t, called)
				} else {
					assert.Equal(t, http.StatusNoContent, rec.Code)
					assert.True(t, called)
				}
			})
		}
	}
}

func TestAdmissionDecodeMessageExactIDs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want any
	}{
		{`9007199254740993`, int64(9007199254740993)},
		{`9223372036854775807`, int64(9223372036854775807)},
		{`-9223372036854775808`, int64(-9223372036854775808)},
		{`"request-1"`, "request-1"},
		{`0`, int64(0)},
		{`""`, ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			for _, envelope := range []struct {
				name, fields string
			}{
				{"request", `"method":"ping"`},
				{"result", `"result":{}`},
				{"error", `"error":{"code":-32603,"message":"client error"}`},
			} {
				t.Run(envelope.name, func(t *testing.T) {
					t.Parallel()
					msg, err := DecodeMessage([]byte(`{"jsonrpc":"2.0","id":` + tc.raw + `,` + envelope.fields + `}`))
					require.NoError(t, err)
					if envelope.name == "request" {
						request, ok := msg.(*jsonrpc2.Request)
						require.True(t, ok)
						assert.Equal(t, tc.want, request.ID.Raw())
					} else {
						response, ok := msg.(*jsonrpc2.Response)
						require.True(t, ok)
						assert.Equal(t, tc.want, response.ID.Raw())
					}
				})
			}
		})
	}
}

// Messages from the backend are read with the case-only envelope check and
// without the params alias check, which apply to client messages only: a
// backend notification or response that spells a member nobody reads oddly
// still decodes and validates, while a client sending its envelope or params
// is refused. Members of an error object get the case-only check either way.
func TestBackendMessagesSkipClientAliasChecks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body    string
		response      bool
		clientAllowed bool
	}{
		{name: "notification with meta in params",
			body: `{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x","meta":{}}}`},
		{name: "response with a top-level _id", body: `{"jsonrpc":"2.0","id":1,"_id":2,"result":{}}`, response: true},
		{name: "error with _data", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"m","_data":1}}`,
			response: true, clientAllowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			msg, err := decodeMessage([]byte(tc.body))
			require.NoError(t, err)
			require.NotNil(t, msg)
			if tc.response {
				require.NoError(t, ValidateResponse([]byte(tc.body)))
			}
			_, err = DecodeMessage([]byte(tc.body))
			if tc.clientAllowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err, "a client sending it is refused")
			}
		})
	}
}
