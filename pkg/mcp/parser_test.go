// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsingMiddleware(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		method         string
		path           string
		contentType    string
		body           string
		expectParsed   bool
		expectedMethod string
		expectedID     interface{}
		expectedResID  string
	}{
		{
			name:           "tools/call request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{"location":"NYC"}}}`,
			expectParsed:   true,
			expectedMethod: "tools/call",
			expectedID:     int64(1), // JSON-RPC library uses int64 for numeric IDs
			expectedResID:  "weather",
		},
		{
			name:           "initialize request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test-client","version":"1.0.0"},"capabilities":{}}}`,
			expectParsed:   true,
			expectedMethod: "initialize",
			expectedID:     "init-1",
			expectedResID:  "test-client",
		},
		{
			name:           "resources/read request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///test.txt"}}`,
			expectParsed:   true,
			expectedMethod: "resources/read",
			expectedID:     int64(2),
			expectedResID:  "file:///test.txt",
		},
		{
			name:           "prompts/get request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"greeting","arguments":{"name":"Alice"}}}`,
			expectParsed:   true,
			expectedMethod: "prompts/get",
			expectedID:     int64(3),
			expectedResID:  "greeting",
		},
		{
			name:           "events/stream request",
			method:         "POST",
			path:           "/mcp",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":4,"method":"events/stream","params":{"name":"clock-tick","arguments":{"zone":"UTC"}}}`,
			expectParsed:   true,
			expectedMethod: "events/stream",
			expectedID:     int64(4),
			expectedResID:  "clock-tick",
		},
		{
			name:           "ping request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":4,"method":"ping","params":{}}`,
			expectParsed:   true,
			expectedMethod: "ping",
			expectedID:     int64(4),
			expectedResID:  "ping",
		},
		{
			name:           "server/discover request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":10,"method":"server/discover","params":{}}`,
			expectParsed:   true,
			expectedMethod: "server/discover",
			expectedID:     int64(10),
			expectedResID:  "discover",
		},
		{
			name:         "GET request - not parsed",
			method:       "GET",
			path:         "/messages",
			contentType:  "application/json",
			body:         "",
			expectParsed: false,
		},
		{
			name:           "non-JSON content type - parsed",
			method:         "POST",
			path:           "/messages",
			contentType:    "text/plain",
			body:           `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			expectParsed:   true,
			expectedMethod: "ping",
			expectedID:     int64(1),
			expectedResID:  "ping",
		},
		{
			name:           "SSE endpoint - parsed",
			method:         "POST",
			path:           "/sse",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sse-tool"}}`,
			expectParsed:   true,
			expectedMethod: "tools/call",
			expectedID:     int64(1),
			expectedResID:  "sse-tool",
		},
		{
			name:           "SSE suffix endpoint with query - parsed",
			method:         "POST",
			path:           "/x/sse?source=test",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"file:///sse.txt"}}`,
			expectParsed:   true,
			expectedMethod: "resources/read",
			expectedID:     int64(11),
			expectedResID:  "file:///sse.txt",
		},
		{
			name:           "non-MCP path - now parsed",
			method:         "POST",
			path:           "/health",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test"}}`,
			expectParsed:   true,
			expectedMethod: "tools/call",
			expectedID:     int64(1),
			expectedResID:  "test",
		},
		{
			name:           "SSE message endpoint - parsed",
			method:         "POST",
			path:           "/sse/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fetch"}}`,
			expectParsed:   true,
			expectedMethod: "tools/call",
			expectedID:     int64(7),
			expectedResID:  "fetch",
		},
		{
			name:           "custom endpoint - parsed",
			method:         "POST",
			path:           "/custom/rpc",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"file:///custom.txt"}}`,
			expectParsed:   true,
			expectedMethod: "resources/read",
			expectedID:     int64(8),
			expectedResID:  "file:///custom.txt",
		},
		{
			name:           "Streamable HTTP single endpoint - parsed",
			method:         "POST",
			path:           "/rpc",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"hello"}}`,
			expectParsed:   true,
			expectedMethod: "prompts/get",
			expectedID:     int64(9),
			expectedResID:  "hello",
		},
		{
			name:           "tools/list request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"cursor":"next-page"}}`,
			expectParsed:   true,
			expectedMethod: "tools/list",
			expectedID:     int64(5),
			expectedResID:  "next-page",
		},
		{
			name:           "logging/setLevel request",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","id":6,"method":"logging/setLevel","params":{"level":"debug"}}`,
			expectParsed:   true,
			expectedMethod: "logging/setLevel",
			expectedID:     int64(6),
			expectedResID:  "debug",
		},
		{
			name:           "notifications/elicitation/complete notification",
			method:         "POST",
			path:           "/messages",
			contentType:    "application/json",
			body:           `{"jsonrpc":"2.0","method":"notifications/elicitation/complete","params":{"elicitationId":"550e8400-e29b-41d4-a716-446655440000"}}`,
			expectParsed:   true,
			expectedMethod: "notifications/elicitation/complete",
			expectedID:     nil,
			expectedResID:  "550e8400-e29b-41d4-a716-446655440000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Create a test handler that captures the context
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			// Wrap with parsing middleware
			middleware := ParsingMiddleware(testHandler)

			// Create test request
			req := httptest.NewRequest(tt.method, tt.path, bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			w := httptest.NewRecorder()

			// Execute the middleware
			middleware.ServeHTTP(w, req)

			// Check if parsing occurred as expected
			parsed := GetParsedMCPRequest(capturedCtx)
			if tt.expectParsed {
				require.NotNil(t, parsed, "Expected MCP request to be parsed")
				assert.Equal(t, tt.expectedMethod, parsed.Method)
				assert.Equal(t, tt.expectedID, parsed.ID)
				assert.Equal(t, tt.expectedResID, parsed.ResourceID)
				assert.True(t, parsed.IsRequest)
				assert.False(t, parsed.IsBatch)
			} else {
				assert.Nil(t, parsed, "Expected MCP request not to be parsed")
			}
		})
	}
}

func TestParsingMiddlewareRejectsAmbiguousJSON(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"}}`
	nextCalled := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})
	req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	ParsingMiddleware(next).ServeHTTP(recorder, req)

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
	assert.NotContains(t, recorder.Body.String(), "allowed")
	assert.NotContains(t, recorder.Body.String(), "denied")

	var response map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
	assert.Equal(t, "2.0", response["jsonrpc"])
	_, hasID := response["id"]
	assert.False(t, hasID)
	errorBody, ok := response["error"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, float64(CodeInvalidRequest), errorBody["code"])
	assert.Equal(t, "Invalid Request", errorBody["message"])
}

func TestParsingMiddlewareRejectsBOMPrefixedAmbiguousJSON(t *testing.T) {
	t.Parallel()

	body := "\xEF\xBB\xBF" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"}}`
	nextCalled := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})
	req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()

	ParsingMiddleware(next).ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.False(t, nextCalled)
}

func TestParsingMiddlewareRejectsBodiesOnNonPOSTMethods(t *testing.T) {
	t.Parallel()

	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather"}}`
	tests := []struct {
		name         string
		method       string
		body         string
		chunked      bool // unknown length (Transfer-Encoding: chunked)
		wantRejected bool
	}{
		{name: "GET without body", method: http.MethodGet},
		{name: "DELETE without body", method: http.MethodDelete},
		{name: "OPTIONS without body", method: http.MethodOptions},
		{name: "lower-case post without body", method: "post"},
		{name: "chunked GET with empty body", method: http.MethodGet, chunked: true},
		{name: "GET with body", method: http.MethodGet, body: body, wantRejected: true},
		{name: "DELETE with body", method: http.MethodDelete, body: body, wantRejected: true},
		{name: "lower-case post with body", method: "post", body: body, wantRejected: true},
		{name: "mixed-case Post with body", method: "Post", body: body, wantRejected: true},
		{name: "PUT with body", method: http.MethodPut, body: body, wantRejected: true},
		{name: "PATCH with body", method: http.MethodPatch, body: body, wantRejected: true},
		{name: "chunked PUT with body", method: http.MethodPut, body: body, chunked: true, wantRejected: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var nextCalled bool
			var forwarded []byte
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				nextCalled = true
				var err error
				forwarded, err = io.ReadAll(r.Body)
				require.NoError(t, err)
			})

			req := httptest.NewRequest(tt.method, "/mcp", nil)
			if tt.body != "" {
				req = httptest.NewRequest(tt.method, "/mcp", strings.NewReader(tt.body))
			}
			if tt.chunked {
				req.ContentLength = -1
				req.Body = io.NopCloser(strings.NewReader(tt.body))
			}
			recorder := httptest.NewRecorder()

			ParsingMiddleware(next).ServeHTTP(recorder, req)

			if tt.wantRejected {
				assert.False(t, nextCalled, "a body on a non-POST method must not reach the next handler")
				assert.Equal(t, http.StatusBadRequest, recorder.Code)
				return
			}
			assert.True(t, nextCalled)
			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Empty(t, forwarded)
		})
	}
}

func TestParsingMiddlewarePreservesValidBody(t *testing.T) {
	t.Parallel()

	const params = `{"name": "weather", "extension":{"keep":true}}`
	const body = `{"jsonrpc":"2.0", "id":9007199254740993, "method":"tools/call", "params":` + params + `}`
	var forwarded []byte
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		parsed := GetParsedMCPRequest(r.Context())
		require.NotNil(t, parsed)
		assert.Equal(t, "tools/call", parsed.Method)
		assert.Equal(t, int64(9007199254740993), parsed.ID)
		assert.Equal(t, "weather", parsed.ResourceID)
		assert.Equal(t, json.RawMessage(params), parsed.Params)
		var err error
		forwarded, err = io.ReadAll(r.Body)
		require.NoError(t, err)
	})
	req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")

	ParsingMiddleware(next).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, []byte(body), forwarded)
}

func TestRepublishParsedMCPRequestRejectsUndecodableParams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		body   string
		wantID any
	}{
		{
			name:   "exponent beyond float64",
			body:   `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"echo","arguments":{"x":1e1000}}}`,
			wantID: int64(9007199254740993),
		},
		{
			name:   "huge integer literal",
			body:   `{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{"name":"echo","arguments":{"x":` + strings.Repeat("9", 400) + `}}}`,
			wantID: "req-1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/messages", nil)
			republished, err := RepublishParsedMCPRequest(req, []byte(tt.body))

			assert.Nil(t, republished)
			var coded CodedError
			require.ErrorAs(t, err, &coded)
			assert.Equal(t, CodeInvalidRequest, coded.Code())
			assert.EqualError(t, err, "Invalid Request")
			var withID interface{ RequestID() any }
			require.ErrorAs(t, err, &withID)
			assert.Equal(t, tt.wantID, withID.RequestID())
		})
	}
}

func TestParsingMiddlewareInitializeParams(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		body      string
		params    json.RawMessage
		arguments map[string]any
	}{
		{name: "omitted params", body: `{"jsonrpc":"2.0","id":1,"method":"initialize"}`},
		{
			name:      "empty params object",
			body:      `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
			params:    json.RawMessage(`{}`),
			arguments: map[string]any{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			handler := ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parsed := GetParsedMCPRequest(r.Context())
				require.NotNil(t, parsed)
				assert.Equal(t, "initialize", parsed.Method)
				assert.Equal(t, tt.params, parsed.Params)
				assert.Equal(t, tt.arguments, parsed.Arguments)
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader(tt.body)))
			assert.Equal(t, http.StatusNoContent, rec.Code)
		})
	}
}

func TestParsingMiddlewareRejectsBatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "batch of requests",
			body: `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},` +
				`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"danger"}}]`,
		},
		{
			name: "batch with leading whitespace",
			body: "  \n\t[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}]",
		},
		{
			name: "empty batch",
			body: `[]`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// The next handler must never run for a batch: reaching it means the
			// batch bypassed rejection and would hit the backend uninspected.
			nextCalled := false
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)

			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			assert.False(t, nextCalled, "batch must be rejected before the next handler")
			assert.Equal(t, http.StatusBadRequest, w.Code)

			var resp struct {
				JSONRPC string `json:"jsonrpc"`
				Error   struct {
					Code    int64  `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, "2.0", resp.JSONRPC)
			assert.Equal(t, CodeInvalidRequest, resp.Error.Code)
			assert.NotEmpty(t, resp.Error.Message)

			// A batch has no single request id to echo. A tagged-struct
			// decode (above) can't tell an absent "id" key apart from a
			// present null -- both decode to the zero value -- so the
			// omission is checked via a map decode instead.
			var asMap map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &asMap))
			_, hasID := asMap["id"]
			assert.False(t, hasID, `"id" key must be omitted, not present as null`)
		})
	}
}

func TestParsingMiddlewareModernHeaders(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name              string
		mcpMethodHeader   string
		mcpNameHeader     string
		expectedMCPMethod string
		expectedMCPName   string
	}{
		{
			name:              "both headers set",
			mcpMethodHeader:   "tools/call",
			mcpNameHeader:     "some-tool",
			expectedMCPMethod: "tools/call",
			expectedMCPName:   "some-tool",
		},
		{
			name:              "neither header set",
			expectedMCPMethod: "",
			expectedMCPName:   "",
		},
		{
			name:              "sentinel-encoded Mcp-Name stored undecoded",
			mcpMethodHeader:   "tools/call",
			mcpNameHeader:     "=?base64?dG9vbA==?=",
			expectedMCPMethod: "tools/call",
			expectedMCPName:   "=?base64?dG9vbA==?=",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather"}}`
			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(body))
			req.Header.Set("Content-Type", "application/json")
			if tt.mcpMethodHeader != "" {
				req.Header.Set("Mcp-Method", tt.mcpMethodHeader)
			}
			if tt.mcpNameHeader != "" {
				req.Header.Set("Mcp-Name", tt.mcpNameHeader)
			}
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			parsed := GetParsedMCPRequest(capturedCtx)
			require.NotNil(t, parsed)
			assert.Equal(t, tt.expectedMCPMethod, parsed.MCPMethodHeader)
			assert.Equal(t, tt.expectedMCPName, parsed.MCPNameHeader)
		})
	}
}

func TestExtractResourceAndArguments(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name               string
		method             string
		params             string
		expectedResourceID string
		expectedArguments  map[string]interface{}
	}{
		{
			name:               "tools/call with arguments",
			method:             "tools/call",
			params:             `{"name":"weather","arguments":{"location":"NYC","units":"metric"}}`,
			expectedResourceID: "weather",
			expectedArguments: map[string]interface{}{
				"location": "NYC",
				"units":    "metric",
			},
		},
		{
			name:               "initialize with client info",
			method:             "initialize",
			params:             `{"protocolVersion":"2024-11-05","clientInfo":{"name":"test-client","version":"1.0.0"},"capabilities":{}}`,
			expectedResourceID: "test-client",
			expectedArguments: map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"clientInfo": map[string]interface{}{
					"name":    "test-client",
					"version": "1.0.0",
				},
				"capabilities": map[string]interface{}{},
			},
		},
		{
			name:               "skills/get with exact URI",
			method:             "skills/get",
			params:             `{"uri":"mcp://example/skill?version=1"}`,
			expectedResourceID: "mcp://example/skill?version=1",
			expectedArguments:  nil,
		},
		{
			name:               "skills/get with non-string URI",
			method:             "skills/get",
			params:             `{"uri":42}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "skills/list with cursor",
			method:             "skills/list",
			params:             `{"cursor":"next-page"}`,
			expectedResourceID: "next-page",
			expectedArguments:  nil,
		},
		{
			name:               "resources/read with URI",
			method:             "resources/read",
			params:             `{"uri":"file:///test.txt"}`,
			expectedResourceID: "file:///test.txt",
			expectedArguments:  nil,
		},
		{
			name:               "prompts/get with arguments",
			method:             "prompts/get",
			params:             `{"name":"greeting","arguments":{"name":"Alice"}}`,
			expectedResourceID: "greeting",
			expectedArguments: map[string]interface{}{
				"name": "Alice",
			},
		},
		{
			name:               "tools/list with cursor",
			method:             "tools/list",
			params:             `{"cursor":"next-page"}`,
			expectedResourceID: "next-page",
			expectedArguments:  nil,
		},
		{
			name:               "ping with empty params",
			method:             "ping",
			params:             `{}`,
			expectedResourceID: "ping",
			expectedArguments:  nil,
		},
		{
			name:               "unknown method",
			method:             "unknown/method",
			params:             `{"someParam":"value"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "elicitation/create with message",
			method:             "elicitation/create",
			params:             `{"message":"Please provide your API key","requestedSchema":{"type":"object","properties":{"apiKey":{"type":"string"}}}}`,
			expectedResourceID: "Please provide your API key",
			expectedArguments: map[string]interface{}{
				"message": "Please provide your API key",
				"requestedSchema": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"apiKey": map[string]interface{}{
							"type": "string",
						},
					},
				},
			},
		},
		{
			name:               "sampling/createMessage with model preferences",
			method:             "sampling/createMessage",
			params:             `{"modelPreferences":{"name":"gpt-4"},"messages":[{"role":"user","content":{"type":"text","text":"Hello"}}],"maxTokens":100}`,
			expectedResourceID: "gpt-4",
			expectedArguments: map[string]interface{}{
				"modelPreferences": map[string]interface{}{
					"name": "gpt-4",
				},
				"messages": []interface{}{
					map[string]interface{}{
						"role": "user",
						"content": map[string]interface{}{
							"type": "text",
							"text": "Hello",
						},
					},
				},
				"maxTokens": float64(100),
			},
		},
		{
			name:               "sampling/createMessage with system prompt",
			method:             "sampling/createMessage",
			params:             `{"systemPrompt":"You are a helpful assistant","messages":[],"maxTokens":100}`,
			expectedResourceID: "You are a helpful assistant",
			expectedArguments: map[string]interface{}{
				"systemPrompt": "You are a helpful assistant",
				"messages":     []interface{}{},
				"maxTokens":    float64(100),
			},
		},
		{
			name:               "resources/subscribe with URI",
			method:             "resources/subscribe",
			params:             `{"uri":"file:///watched.txt"}`,
			expectedResourceID: "file:///watched.txt",
			expectedArguments:  nil,
		},
		{
			name:               "resources/unsubscribe with URI",
			method:             "resources/unsubscribe",
			params:             `{"uri":"file:///unwatched.txt"}`,
			expectedResourceID: "file:///unwatched.txt",
			expectedArguments:  nil,
		},
		{
			name:               "resources/templates/list with cursor",
			method:             "resources/templates/list",
			params:             `{"cursor":"page-2"}`,
			expectedResourceID: "page-2",
			expectedArguments:  nil,
		},
		{
			name:               "roots/list empty params",
			method:             "roots/list",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/progress with string token",
			method:             "notifications/progress",
			params:             `{"progressToken":"task-456","progress":75,"total":100}`,
			expectedResourceID: "task-456",
			expectedArguments: map[string]interface{}{
				"progressToken": "task-456",
				"progress":      float64(75),
				"total":         float64(100),
			},
		},
		{
			name:               "notifications/progress with numeric token",
			method:             "notifications/progress",
			params:             `{"progressToken":123,"progress":50}`,
			expectedResourceID: "123",
			expectedArguments: map[string]interface{}{
				"progressToken": float64(123),
				"progress":      float64(50),
			},
		},
		{
			name:               "notifications/cancelled with string requestId",
			method:             "notifications/cancelled",
			params:             `{"requestId":"req-789","reason":"User cancelled"}`,
			expectedResourceID: "req-789",
			expectedArguments: map[string]interface{}{
				"requestId": "req-789",
				"reason":    "User cancelled",
			},
		},
		{
			name:               "notifications/cancelled with numeric requestId",
			method:             "notifications/cancelled",
			params:             `{"requestId":456}`,
			expectedResourceID: "456",
			expectedArguments: map[string]interface{}{
				"requestId": float64(456),
			},
		},
		{
			name:               "tasks/get with taskId",
			method:             "tasks/get",
			params:             `{"taskId":"786512e2-9e0d-44bd-8f29-789f320fe840"}`,
			expectedResourceID: "786512e2-9e0d-44bd-8f29-789f320fe840",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/cancel with taskId",
			method:             "tasks/cancel",
			params:             `{"taskId":"abc-123-def-456"}`,
			expectedResourceID: "abc-123-def-456",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/result with taskId",
			method:             "tasks/result",
			params:             `{"taskId":"task-result-id-789"}`,
			expectedResourceID: "task-result-id-789",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/get with numeric taskId",
			method:             "tasks/get",
			params:             `{"taskId":12345}`,
			expectedResourceID: "12345",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/cancel with numeric taskId",
			method:             "tasks/cancel",
			params:             `{"taskId":67890}`,
			expectedResourceID: "67890",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/result with numeric taskId",
			method:             "tasks/result",
			params:             `{"taskId":11111}`,
			expectedResourceID: "11111",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/list with cursor",
			method:             "tasks/list",
			params:             `{"cursor":"next-page-cursor"}`,
			expectedResourceID: "next-page-cursor",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/list without cursor",
			method:             "tasks/list",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/tasks/status with taskId",
			method:             "notifications/tasks/status",
			params:             `{"taskId":"status-notification-task-id","status":"completed","createdAt":"2025-11-25T10:30:00Z","ttl":60000}`,
			expectedResourceID: "status-notification-task-id",
			expectedArguments: map[string]interface{}{
				"taskId":    "status-notification-task-id",
				"status":    "completed",
				"createdAt": "2025-11-25T10:30:00Z",
				"ttl":       float64(60000),
			},
		},
		{
			name:               "notifications/tasks/status with numeric taskId",
			method:             "notifications/tasks/status",
			params:             `{"taskId":99999,"status":"running","createdAt":"2025-11-25T10:35:00Z"}`,
			expectedResourceID: "99999",
			expectedArguments: map[string]interface{}{
				"taskId":    float64(99999),
				"status":    "running",
				"createdAt": "2025-11-25T10:35:00Z",
			},
		},
		{
			name:               "completion/complete with PromptReference",
			method:             "completion/complete",
			params:             `{"ref":{"type":"ref/prompt","name":"greeting"},"argument":{"name":"user","value":"Alice"}}`,
			expectedResourceID: "greeting",
			expectedArguments: map[string]interface{}{
				"ref": map[string]interface{}{
					"type": "ref/prompt",
					"name": "greeting",
				},
				"argument": map[string]interface{}{
					"name":  "user",
					"value": "Alice",
				},
			},
		},
		{
			name:               "completion/complete with ResourceTemplateReference",
			method:             "completion/complete",
			params:             `{"ref":{"type":"ref/resource","uri":"template://example"},"argument":{"name":"param","value":"test"}}`,
			expectedResourceID: "template://example",
			expectedArguments: map[string]interface{}{
				"ref": map[string]interface{}{
					"type": "ref/resource",
					"uri":  "template://example",
				},
				"argument": map[string]interface{}{
					"name":  "param",
					"value": "test",
				},
			},
		},
		{
			name:               "notifications/prompts/list_changed",
			method:             "notifications/prompts/list_changed",
			params:             `{}`,
			expectedResourceID: "prompts",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/resources/list_changed",
			method:             "notifications/resources/list_changed",
			params:             `{}`,
			expectedResourceID: "resources",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/resources/updated",
			method:             "notifications/resources/updated",
			params:             `{"uri":"file:///updated.txt"}`,
			expectedResourceID: "resources",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/tools/list_changed",
			method:             "notifications/tools/list_changed",
			params:             `{}`,
			expectedResourceID: "tools",
			expectedArguments:  nil,
		},
		// Edge cases and additional coverage
		{
			name:               "empty params for method with handler",
			method:             "tools/call",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "null params",
			method:             "tools/call",
			params:             `null`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "resources/read with empty uri",
			method:             "resources/read",
			params:             `{"uri":""}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "resources/read with missing uri",
			method:             "resources/read",
			params:             `{"other":"value"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "logging/setLevel with missing level",
			method:             "logging/setLevel",
			params:             `{"other":"value"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/message with method field",
			method:             "notifications/message",
			params:             `{"method":"test-method","data":"test"}`,
			expectedResourceID: "test-method",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/message without method field",
			method:             "notifications/message",
			params:             `{"data":"test"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "elicitation/create without message",
			method:             "elicitation/create",
			params:             `{"requestedSchema":{"type":"object"}}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"requestedSchema": map[string]interface{}{
					"type": "object",
				},
			},
		},
		{
			name:               "sampling/createMessage without preferences or prompt",
			method:             "sampling/createMessage",
			params:             `{"messages":[],"maxTokens":100}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"messages":  []interface{}{},
				"maxTokens": float64(100),
			},
		},
		{
			name:               "sampling/createMessage with long system prompt",
			method:             "sampling/createMessage",
			params:             `{"systemPrompt":"This is a very long system prompt that exceeds fifty characters and should be truncated","messages":[],"maxTokens":100}`,
			expectedResourceID: "This is a very long system prompt that exceeds fif",
			expectedArguments: map[string]interface{}{
				"systemPrompt": "This is a very long system prompt that exceeds fifty characters and should be truncated",
				"messages":     []interface{}{},
				"maxTokens":    float64(100),
			},
		},
		{
			name:               "sampling/createMessage with multi-byte character across the cut",
			method:             "sampling/createMessage",
			params:             `{"systemPrompt":"` + strings.Repeat("a", 49) + `é and more","messages":[],"maxTokens":100}`,
			expectedResourceID: strings.Repeat("a", 49),
			expectedArguments: map[string]interface{}{
				"systemPrompt": strings.Repeat("a", 49) + "é and more",
				"messages":     []interface{}{},
				"maxTokens":    float64(100),
			},
		},
		{
			name:               "resources/subscribe with missing uri",
			method:             "resources/subscribe",
			params:             `{"other":"value"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "resources/unsubscribe with missing uri",
			method:             "resources/unsubscribe",
			params:             `{"other":"value"}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "completion/complete with legacy string ref",
			method:             "completion/complete",
			params:             `{"ref":"legacy-ref","argument":{"name":"test","value":"val"}}`,
			expectedResourceID: "legacy-ref",
			expectedArguments: map[string]interface{}{
				"ref": "legacy-ref",
				"argument": map[string]interface{}{
					"name":  "test",
					"value": "val",
				},
			},
		},
		{
			name:               "completion/complete with invalid ref type",
			method:             "completion/complete",
			params:             `{"ref":123,"argument":{"name":"test","value":"val"}}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"ref":      float64(123),
				"argument": map[string]interface{}{"name": "test", "value": "val"},
			},
		},
		{
			name:               "completion/complete with ref missing name and uri",
			method:             "completion/complete",
			params:             `{"ref":{"type":"ref/prompt"},"argument":{"name":"test","value":"val"}}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"ref": map[string]interface{}{
					"type": "ref/prompt",
				},
				"argument": map[string]interface{}{
					"name":  "test",
					"value": "val",
				},
			},
		},
		{
			name:               "notifications/progress with missing progressToken",
			method:             "notifications/progress",
			params:             `{"progress":50}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"progress": float64(50),
			},
		},
		{
			name:               "notifications/cancelled with missing requestId",
			method:             "notifications/cancelled",
			params:             `{"reason":"User cancelled"}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"reason": "User cancelled",
			},
		},
		{
			name:               "tasks/get with missing taskId",
			method:             "tasks/get",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/cancel with missing taskId",
			method:             "tasks/cancel",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "tasks/result with missing taskId",
			method:             "tasks/result",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/tasks/status with missing taskId",
			method:             "notifications/tasks/status",
			params:             `{"status":"completed"}`,
			expectedResourceID: "",
			expectedArguments: map[string]interface{}{
				"status": "completed",
			},
		},
		{
			name:               "tools/list with empty cursor",
			method:             "tools/list",
			params:             `{"cursor":""}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "prompts/list with empty cursor",
			method:             "prompts/list",
			params:             `{"cursor":""}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "resources/list with empty cursor",
			method:             "resources/list",
			params:             `{"cursor":""}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "resources/templates/list with empty cursor",
			method:             "resources/templates/list",
			params:             `{"cursor":""}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "roots/list with cursor",
			method:             "roots/list",
			params:             `{"cursor":"page-2"}`,
			expectedResourceID: "page-2",
			expectedArguments:  nil,
		},
		{
			name:               "notifications/elicitation/complete with elicitationId",
			method:             "notifications/elicitation/complete",
			params:             `{"elicitationId":"550e8400-e29b-41d4-a716-446655440000"}`,
			expectedResourceID: "550e8400-e29b-41d4-a716-446655440000",
			expectedArguments: map[string]interface{}{
				"elicitationId": "550e8400-e29b-41d4-a716-446655440000",
			},
		},
		{
			name:               "notifications/elicitation/complete with missing elicitationId",
			method:             "notifications/elicitation/complete",
			params:             `{}`,
			expectedResourceID: "",
			expectedArguments:  map[string]interface{}{},
		},
		{
			name:               "events/poll with name and arguments",
			method:             "events/poll",
			params:             `{"name":"clock-tick","arguments":{"zone":"UTC"},"cursor":"c1"}`,
			expectedResourceID: "clock-tick",
			expectedArguments:  map[string]interface{}{"zone": "UTC"},
		},
		{
			name:               "events/stream with name and arguments",
			method:             "events/stream",
			params:             `{"name":"clock-tick","arguments":{"zone":"UTC"}}`,
			expectedResourceID: "clock-tick",
			expectedArguments:  map[string]interface{}{"zone": "UTC"},
		},
		{
			name:   "events/subscribe with name, arguments and delivery",
			method: "events/subscribe",
			params: `{"name":"clock-tick","arguments":{"zone":"UTC"},` +
				`"delivery":{"mode":"webhook","url":"https://hook.example","secret":"s3cr3t"}}`,
			expectedResourceID: "clock-tick",
			expectedArguments:  map[string]interface{}{"zone": "UTC"},
		},
		{
			name:               "events/unsubscribe with name and arguments",
			method:             "events/unsubscribe",
			params:             `{"name":"clock-tick","arguments":{"zone":"UTC"}}`,
			expectedResourceID: "clock-tick",
			expectedArguments:  map[string]interface{}{"zone": "UTC"},
		},
		{
			name:               "events/poll without name",
			method:             "events/poll",
			params:             `{"arguments":{"zone":"UTC"}}`,
			expectedResourceID: "",
			expectedArguments:  map[string]interface{}{"zone": "UTC"},
		},
		{
			name:               "events/stream with non-string name",
			method:             "events/stream",
			params:             `{"name":42}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "events/subscribe with object name",
			method:             "events/subscribe",
			params:             `{"name":{"value":"clock-tick"}}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
		{
			name:               "events/unsubscribe with non-object arguments",
			method:             "events/unsubscribe",
			params:             `{"name":"clock-tick","arguments":"zone=UTC"}`,
			expectedResourceID: "clock-tick",
			expectedArguments:  nil,
		},
		{
			name:               "events/list with cursor",
			method:             "events/list",
			params:             `{"cursor":"page-2"}`,
			expectedResourceID: "page-2",
			expectedArguments:  nil,
		},
		{
			name:               "events/list ignores a name member",
			method:             "events/list",
			params:             `{"name":"clock-tick","arguments":{"zone":"UTC"}}`,
			expectedResourceID: "",
			expectedArguments:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var params map[string]any
			if tt.params != "" {
				require.NoError(t, json.Unmarshal([]byte(tt.params), &params))
			}

			resourceID, arguments, meta := extractResourceAndArguments(tt.method, params)

			assert.Equal(t, tt.expectedResourceID, resourceID)
			if tt.expectedArguments == nil {
				assert.Nil(t, arguments)
			} else {
				assert.Equal(t, tt.expectedArguments, arguments)
			}
			// No _meta field in these test cases, so it should always be nil
			assert.Nil(t, meta)
		})
	}
}

func TestConvenienceFunctions(t *testing.T) {
	t.Parallel()
	// Create a context with parsed MCP request
	parsed := &ParsedMCPRequest{
		Method:     "tools/call",
		ID:         "test-id",
		ResourceID: "weather",
		Arguments: map[string]interface{}{
			"location": "NYC",
		},
		Meta: map[string]interface{}{
			"progressToken": "abc123",
			"traceparent":   "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		},
	}
	ctx := context.WithValue(context.Background(), MCPRequestContextKey, parsed)

	// Test GetMCPMethod
	method := GetMCPMethod(ctx)
	assert.Equal(t, "tools/call", method)

	// Test GetMCPResourceID
	resourceID := GetMCPResourceID(ctx)
	assert.Equal(t, "weather", resourceID)

	// Test with empty context
	emptyCtx := context.Background()
	assert.Equal(t, "", GetMCPMethod(emptyCtx))
	assert.Equal(t, "", GetMCPResourceID(emptyCtx))
}

func TestMetaFieldParsing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		body         string
		expectedMeta map[string]interface{}
	}{
		{
			name: "progressToken in _meta",
			body: `{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"arguments": {"location": "NYC"},
					"_meta": {
						"progressToken": "abc123"
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"progressToken": "abc123",
			},
		},
		{
			name: "traceparent in _meta",
			body: `{
				"jsonrpc": "2.0",
				"id": 2,
				"method": "resources/read",
				"params": {
					"uri": "file:///test.txt",
					"_meta": {
						"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
			},
		},
		{
			name: "multiple fields in _meta",
			body: `{
				"jsonrpc": "2.0",
				"id": 3,
				"method": "prompts/get",
				"params": {
					"name": "greeting",
					"_meta": {
						"progressToken": "xyz789",
						"traceparent": "00-trace-id-span-id-01",
						"custom.domain/key": "value",
						"requestId": "req-123"
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"progressToken":     "xyz789",
				"traceparent":       "00-trace-id-span-id-01",
				"custom.domain/key": "value",
				"requestId":         "req-123",
			},
		},
		{
			name: "nested objects in _meta",
			body: `{
				"jsonrpc": "2.0",
				"id": 4,
				"method": "tools/call",
				"params": {
					"name": "test",
					"_meta": {
						"nested": {
							"deep": {
								"value": "test"
							}
						}
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"nested": map[string]interface{}{
					"deep": map[string]interface{}{
						"value": "test",
					},
				},
			},
		},
		{
			name: "no _meta field",
			body: `{
				"jsonrpc": "2.0",
				"id": 5,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"arguments": {"location": "NYC"}
				}
			}`,
			expectedMeta: nil,
		},
		{
			name: "empty _meta object",
			body: `{
				"jsonrpc": "2.0",
				"id": 6,
				"method": "tools/list",
				"params": {
					"_meta": {}
				}
			}`,
			expectedMeta: map[string]interface{}{},
		},
		{
			name: "_meta with various value types",
			body: `{
				"jsonrpc": "2.0",
				"id": 7,
				"method": "initialize",
				"params": {
					"protocolVersion": "2024-11-05",
					"clientInfo": {"name": "test"},
					"_meta": {
						"string": "value",
						"number": 42,
						"boolean": true,
						"null": null,
						"array": [1, 2, 3]
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"string":  "value",
				"number":  float64(42),
				"boolean": true,
				"null":    nil,
				"array":   []interface{}{float64(1), float64(2), float64(3)},
			},
		},
		{
			name: "_meta in notification (no id)",
			body: `{
				"jsonrpc": "2.0",
				"method": "notifications/progress",
				"params": {
					"progressToken": "notify-123",
					"progress": 50,
					"_meta": {
						"correlationId": "corr-456"
					}
				}
			}`,
			expectedMeta: map[string]interface{}{
				"correlationId": "corr-456",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)
			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			parsed := GetParsedMCPRequest(capturedCtx)
			require.NotNil(t, parsed)

			if tt.expectedMeta == nil {
				assert.Nil(t, parsed.Meta)
			} else {
				assert.Equal(t, tt.expectedMeta, parsed.Meta)
			}
		})
	}
}

func TestModernMetaParsing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                    string
		body                    string
		expectedClientInfo      map[string]interface{}
		expectedProtocolVersion string
	}{
		{
			name: "clientInfo and protocolVersion present",
			body: `{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"_meta": {
						"io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1.0"},
						"io.modelcontextprotocol/protocolVersion": "2026-07-28"
					}
				}
			}`,
			expectedClientInfo: map[string]interface{}{
				"name":    "test-client",
				"version": "1.0",
			},
			expectedProtocolVersion: "2026-07-28",
		},
		{
			name: "_meta absent",
			body: `{
				"jsonrpc": "2.0",
				"id": 2,
				"method": "tools/call",
				"params": {
					"name": "weather"
				}
			}`,
			expectedClientInfo:      nil,
			expectedProtocolVersion: "",
		},
		{
			name: "_meta present without modern keys",
			body: `{
				"jsonrpc": "2.0",
				"id": 3,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"_meta": {
						"progressToken": "abc123"
					}
				}
			}`,
			expectedClientInfo:      nil,
			expectedProtocolVersion: "",
		},
		{
			name: "protocolVersion wrong type",
			body: `{
				"jsonrpc": "2.0",
				"id": 4,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"_meta": {
						"io.modelcontextprotocol/protocolVersion": 12345
					}
				}
			}`,
			expectedClientInfo:      nil,
			expectedProtocolVersion: "",
		},
		{
			name: "clientInfo wrong type",
			body: `{
				"jsonrpc": "2.0",
				"id": 5,
				"method": "tools/call",
				"params": {
					"name": "weather",
					"_meta": {
						"io.modelcontextprotocol/clientInfo": "not-an-object"
					}
				}
			}`,
			expectedClientInfo:      nil,
			expectedProtocolVersion: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)
			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			parsed := GetParsedMCPRequest(capturedCtx)
			require.NotNil(t, parsed)
			assert.Equal(t, tt.expectedClientInfo, parsed.ClientInfo)
			assert.Equal(t, tt.expectedProtocolVersion, parsed.ProtocolVersion)
		})
	}
}

func TestMetaFieldInvalidTypes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		body          string
		expectParsed  bool
		expectNilMeta bool
	}{
		{
			name: "_meta as string (invalid)",
			body: `{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {
					"name": "test",
					"_meta": "should-be-object"
				}
			}`,
			expectParsed:  true,
			expectNilMeta: true,
		},
		{
			name: "_meta as array (invalid)",
			body: `{
				"jsonrpc": "2.0",
				"id": 2,
				"method": "tools/call",
				"params": {
					"name": "test",
					"_meta": ["should", "be", "object"]
				}
			}`,
			expectParsed:  true,
			expectNilMeta: true,
		},
		{
			name: "_meta as number (invalid)",
			body: `{
				"jsonrpc": "2.0",
				"id": 3,
				"method": "tools/call",
				"params": {
					"name": "test",
					"_meta": 123
				}
			}`,
			expectParsed:  true,
			expectNilMeta: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)
			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			parsed := GetParsedMCPRequest(capturedCtx)
			if tt.expectParsed {
				require.NotNil(t, parsed)
				if tt.expectNilMeta {
					assert.Nil(t, parsed.Meta, "Expected Meta to be nil for invalid _meta type")
				}
			} else {
				assert.Nil(t, parsed)
			}
		})
	}
}

func TestShouldParseMCPRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		method      string
		path        string
		contentType string
		expected    bool
	}{
		{
			name:        "POST to /messages with JSON",
			method:      "POST",
			path:        "/messages",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to /mcp with JSON",
			method:      "POST",
			path:        "/mcp",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "GET request",
			method:      "GET",
			path:        "/messages",
			contentType: "application/json",
			expected:    false,
		},
		{
			name:        "POST with non-JSON content type",
			method:      "POST",
			path:        "/messages",
			contentType: "text/plain",
			expected:    true,
		},
		{
			name:        "POST to SSE endpoint",
			method:      "POST",
			path:        "/sse",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to SSE suffix endpoint",
			method:      "POST",
			path:        "/x/sse",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to non-MCP path - now parsed",
			method:      "POST",
			path:        "/health",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to custom endpoint with JSON",
			method:      "POST",
			path:        "/custom/rpc",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to SSE messages endpoint with JSON",
			method:      "POST",
			path:        "/sse/messages",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST to single RPC endpoint with JSON",
			method:      "POST",
			path:        "/rpc",
			contentType: "application/json",
			expected:    true,
		},
		{
			name:        "POST with JSON charset",
			method:      "POST",
			path:        "/any/path",
			contentType: "application/json; charset=utf-8",
			expected:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.Header.Set("Content-Type", tt.contentType)

			result := shouldParseMCPRequest(req)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestParsingAndRepublishingResponses(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		body string
	}{
		{name: "result", body: `{"jsonrpc":"2.0","id":1,"result":{}}`},
		{name: "error", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"error"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			holder := &ParsedRequestHolder{}
			req := httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader(tt.body))
			req = req.WithContext(WithParsedRequestHolder(req.Context(), holder))
			handler := ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Nil(t, GetParsedMCPRequest(r.Context()))
				forwarded, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				assert.Equal(t, tt.body, string(forwarded))
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusNoContent, rec.Code)
			assert.Nil(t, holder.Parsed)

			republished, err := RepublishParsedMCPRequest(req, []byte(tt.body))
			require.EqualError(t, err, "republished body is not a valid JSON-RPC request")
			assert.Nil(t, republished)
			assert.Nil(t, holder.Parsed)
		})
	}
}

func TestMiddlewarePreservesRequestBody(t *testing.T) {
	t.Parallel()
	originalBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather"}}`

	// Create a test handler that reads the request body
	var capturedBody string
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		capturedBody = string(bodyBytes)
		w.WriteHeader(http.StatusOK)
	})

	// Wrap with parsing middleware
	middleware := ParsingMiddleware(testHandler)

	// Create test request
	req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(originalBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	// Execute the middleware
	middleware.ServeHTTP(w, req)

	// Verify the request body was preserved for the next handler
	assert.Equal(t, originalBody, capturedBody)
}

func TestParsingMiddlewareErrorHandling(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		method       string
		path         string
		contentType  string
		body         io.Reader
		expectParsed bool
	}{
		{
			name:         "body read error simulation",
			method:       "POST",
			path:         "/messages",
			contentType:  "application/json",
			body:         &errorReader{},
			expectParsed: false,
		},
		{
			name:         "empty body",
			method:       "POST",
			path:         "/messages",
			contentType:  "application/json",
			body:         bytes.NewBufferString(""),
			expectParsed: false,
		},
		{
			name:         "malformed JSON",
			method:       "POST",
			path:         "/messages",
			contentType:  "application/json",
			body:         bytes.NewBufferString(`{"invalid json`),
			expectParsed: false,
		},
		// A top-level JSON array is a JSON-RPC batch; ParsingMiddleware rejects
		// it outright (see TestParsingMiddlewareRejectsBatch) rather than passing
		// it through, so it is deliberately not exercised here.
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Create a test handler that captures the context
			var capturedCtx context.Context
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedCtx = r.Context()
				w.WriteHeader(http.StatusOK)
			})

			// Wrap with parsing middleware
			middleware := ParsingMiddleware(testHandler)

			// Create test request
			req := httptest.NewRequest(tt.method, tt.path, tt.body)
			req.Header.Set("Content-Type", tt.contentType)
			w := httptest.NewRecorder()

			// Execute the middleware
			middleware.ServeHTTP(w, req)

			assert.Nil(t, capturedCtx, "invalid bodies must not reach the handler")
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

// errorReader simulates an io.Reader that always returns an error
type errorReader struct{}

func (*errorReader) Read(_ []byte) (n int, err error) {
	return 0, io.ErrUnexpectedEOF
}

func TestExtractResourceAndArgumentsNilParams(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name               string
		method             string
		expectedResourceID string
	}{
		{
			name:               "method with static resource ID",
			method:             "ping",
			expectedResourceID: "ping",
		},
		{
			name:               "method without handler or static ID",
			method:             "unknown/method",
			expectedResourceID: "",
		},
		{
			name:               "notifications/initialized",
			method:             "notifications/initialized",
			expectedResourceID: "initialized",
		},
		{
			name:               "server/discover",
			method:             "server/discover",
			expectedResourceID: "discover",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resourceID, arguments, meta := extractResourceAndArguments(tt.method, nil)
			assert.Equal(t, tt.expectedResourceID, resourceID)
			assert.Nil(t, arguments)
			assert.Nil(t, meta)
		})
	}
}

func TestConvenienceFunctionsWithNilContext(t *testing.T) {
	t.Parallel()
	// Test convenience functions with nil parsed request
	ctx := context.Background()

	assert.Equal(t, "", GetMCPMethod(ctx))
	assert.Equal(t, "", GetMCPResourceID(ctx))
}

func TestHandlerFunctionsEdgeCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		handler    func(map[string]interface{}) (string, map[string]interface{})
		params     map[string]interface{}
		expectedID string
		checkArgs  bool
	}{
		{
			name:    "handleInitializeMethod with missing clientInfo",
			handler: handleInitializeMethod,
			params: map[string]interface{}{
				"protocolVersion": "2024-11-05",
			},
			expectedID: "",
			checkArgs:  true,
		},
		{
			name:    "handleInitializeMethod with non-map clientInfo",
			handler: handleInitializeMethod,
			params: map[string]interface{}{
				"clientInfo": "not-a-map",
			},
			expectedID: "",
			checkArgs:  true,
		},
		{
			name:    "handleInitializeMethod with clientInfo missing name",
			handler: handleInitializeMethod,
			params: map[string]interface{}{
				"clientInfo": map[string]interface{}{
					"version": "1.0.0",
				},
			},
			expectedID: "",
			checkArgs:  true,
		},
		{
			name:    "handleNamedResourceMethod with non-string name",
			handler: handleNamedResourceMethod,
			params: map[string]interface{}{
				"name": 123,
			},
			expectedID: "",
			checkArgs:  false,
		},
		{
			name:    "handleNamedResourceMethod with non-map arguments",
			handler: handleNamedResourceMethod,
			params: map[string]interface{}{
				"name":      "test",
				"arguments": "not-a-map",
			},
			expectedID: "test",
			checkArgs:  false,
		},
		{
			name:    "handleSamplingMethod with non-map modelPreferences",
			handler: handleSamplingMethod,
			params: map[string]interface{}{
				"modelPreferences": "not-a-map",
			},
			expectedID: "",
			checkArgs:  true,
		},
		{
			name:    "handleSamplingMethod with modelPreferences missing name",
			handler: handleSamplingMethod,
			params: map[string]interface{}{
				"modelPreferences": map[string]interface{}{
					"speedPriority": 1,
				},
			},
			expectedID: "",
			checkArgs:  true,
		},
		{
			name:    "handleProgressNotificationMethod with invalid numeric token",
			handler: handleProgressNotificationMethod,
			params: map[string]interface{}{
				"progressToken": "not-a-number",
			},
			expectedID: "not-a-number",
			checkArgs:  true,
		},
		{
			name:    "handleCancelledNotificationMethod with invalid numeric requestId",
			handler: handleCancelledNotificationMethod,
			params: map[string]interface{}{
				"requestId": "not-a-number",
			},
			expectedID: "not-a-number",
			checkArgs:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resourceID, args := tt.handler(tt.params)
			assert.Equal(t, tt.expectedID, resourceID)
			if tt.checkArgs {
				assert.Equal(t, tt.params, args)
			}
		})
	}
}

func TestParsingMiddlewareIntegration(t *testing.T) {
	t.Parallel()
	// Test that the middleware correctly integrates with a full request/response cycle
	tests := []struct {
		name               string
		body               string
		expectedMethod     string
		expectedResourceID string
		expectedArguments  map[string]interface{}
	}{
		{
			name: "complex nested parameters",
			body: `{
				"jsonrpc": "2.0",
				"id": "complex-1",
				"method": "tools/call",
				"params": {
					"name": "complex_tool",
					"arguments": {
						"nested": {
							"deep": {
								"value": "test"
							}
						},
						"array": [1, 2, 3],
						"boolean": true,
						"null": null
					}
				}
			}`,
			expectedMethod:     "tools/call",
			expectedResourceID: "complex_tool",
			expectedArguments: map[string]interface{}{
				"nested": map[string]interface{}{
					"deep": map[string]interface{}{
						"value": "test",
					},
				},
				"array":   []interface{}{float64(1), float64(2), float64(3)},
				"boolean": true,
				"null":    nil,
			},
		},
		{
			name: "JSON-RPC notification (no id)",
			body: `{
				"jsonrpc": "2.0",
				"method": "notifications/message",
				"params": {
					"method": "log",
					"level": "info",
					"message": "test"
				}
			}`,
			expectedMethod:     "notifications/message",
			expectedResourceID: "log",
			expectedArguments:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var parsed *ParsedMCPRequest
			testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parsed = GetParsedMCPRequest(r.Context())
				w.WriteHeader(http.StatusOK)
			})

			middleware := ParsingMiddleware(testHandler)
			req := httptest.NewRequest("POST", "/messages", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()

			middleware.ServeHTTP(w, req)

			if tt.expectedMethod != "" {
				require.NotNil(t, parsed)
				assert.Equal(t, tt.expectedMethod, parsed.Method)
				assert.Equal(t, tt.expectedResourceID, parsed.ResourceID)
				assert.Equal(t, tt.expectedArguments, parsed.Arguments)
			} else {
				assert.Nil(t, parsed)
			}
		})
	}
}

func TestRepublishParsedMCPRequest(t *testing.T) {
	t.Parallel()

	const oldBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"old-tool","arguments":{"a":1}}}`
	const newParams = `{"name": "new-tool", "arguments":{"b":2}}`
	const newBody = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":` + newParams + `}`

	tests := []struct {
		name          string
		body          []byte
		expectErr     bool
		expectBatch   bool
		expectNilReq  bool
		checkResponse func(t *testing.T, req *http.Request, err error)
	}{
		{
			name: "happy re-parse reflects new body",
			body: []byte(newBody),
			checkResponse: func(t *testing.T, req *http.Request, err error) {
				t.Helper()
				require.NoError(t, err)
				parsed := GetParsedMCPRequest(req.Context())
				require.NotNil(t, parsed)
				assert.Equal(t, "tools/call", parsed.Method)
				assert.Equal(t, "new-tool", parsed.ResourceID)
				assert.Equal(t, map[string]interface{}{"b": float64(2)}, parsed.Arguments)
				assert.Equal(t, json.RawMessage(newParams), parsed.Params)
				assert.Equal(t, int64(2), parsed.ID)
				assert.False(t, parsed.IsBatch)
			},
		},
		{
			name:        "batch body rejected before parsing",
			body:        []byte(`[{"jsonrpc":"2.0","method":"tools/call","id":1}]`),
			expectErr:   true,
			expectBatch: true,
		},
		{
			name:        "whitespace-prefixed batch still detected",
			body:        []byte(" \t[{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":1}]"),
			expectErr:   true,
			expectBatch: true,
		},
		{
			name:      "result without ID is rejected",
			body:      []byte(`{"jsonrpc":"2.0","result":{}}`),
			expectErr: true,
		},
		{
			name:      "empty object is not a request",
			body:      []byte(`{}`),
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(oldBody))
			req.Header.Set("Content-Type", "application/json")
			var capturedOldCtx context.Context
			testHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				capturedOldCtx = r.Context()
			})
			ParsingMiddleware(testHandler).ServeHTTP(httptest.NewRecorder(), req)
			require.NotNil(t, GetParsedMCPRequest(capturedOldCtx), "precondition: old body must have parsed")
			req = req.WithContext(capturedOldCtx)

			republished, err := RepublishParsedMCPRequest(req, tt.body)

			if tt.expectErr {
				require.Error(t, err)
				assert.Nil(t, republished)
				if tt.expectBatch {
					var batchErr *BatchUnsupportedError
					assert.ErrorAs(t, err, &batchErr)
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, republished)
			if tt.checkResponse != nil {
				tt.checkResponse(t, republished, err)
			}

			// The original request's context must still yield the OLD parse:
			// RepublishParsedMCPRequest must not mutate the caller's request.
			oldParsed := GetParsedMCPRequest(req.Context())
			require.NotNil(t, oldParsed)
			assert.Equal(t, "old-tool", oldParsed.ResourceID)
		})
	}
}

func TestRepublishParsedMCPRequestRejectsAmbiguousBody(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/messages", nil)
	for _, body := range [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"}}`),
		[]byte("\xEF\xBB\xBF" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"}}`),
		[]byte(`{"padding":1e1000,"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"}}`),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"allowed","Name":"denied"},"padding":1e1000}`),
	} {
		republished, err := RepublishParsedMCPRequest(req, body)

		require.Error(t, err)
		assert.Nil(t, republished)
		var coded CodedError
		require.ErrorAs(t, err, &coded)
		assert.Equal(t, CodeInvalidRequest, coded.Code())
		assert.Equal(t, "Invalid Request", err.Error())
		assert.Empty(t, coded.Data())
	}
}

func TestRepublishParsedMCPRequestHeaders(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(""))
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "some-tool")

	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather"}}`)
	republished, err := RepublishParsedMCPRequest(req, body)
	require.NoError(t, err)

	parsed := GetParsedMCPRequest(republished.Context())
	require.NotNil(t, parsed)
	assert.Equal(t, "tools/call", parsed.MCPMethodHeader)
	assert.Equal(t, "some-tool", parsed.MCPNameHeader)
}

func TestRepublishParsedMCPRequestHolder(t *testing.T) {
	t.Parallel()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather"}}`)

	t.Run("holder present is refreshed", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(""))
		holder := &ParsedRequestHolder{}
		req = req.WithContext(WithParsedRequestHolder(req.Context(), holder))

		republished, err := RepublishParsedMCPRequest(req, body)
		require.NoError(t, err)
		require.NotNil(t, republished)
		require.NotNil(t, holder.Parsed)
		assert.Equal(t, "weather", holder.Parsed.ResourceID)
	})

	t.Run("holder absent does not panic", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/messages", bytes.NewBufferString(""))

		republished, err := RepublishParsedMCPRequest(req, body)
		require.NoError(t, err)
		require.NotNil(t, republished)
	})
}
