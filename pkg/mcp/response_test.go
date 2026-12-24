// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseMCPResponse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want ParsedMCPResponse
	}{
		{
			name: "empty body",
			body: "",
		},
		{
			name: "success response with result",
			body: `{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"hello"}]}}`,
		},
		{
			name: "error response with internal error",
			body: `{"jsonrpc":"2.0","id":"1","error":{"code":-32603,"message":"GitLab API error: 401 Unauthorized"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: "GitLab API error: 401 Unauthorized"},
		},
		{
			name: "error message with escaped JSON",
			body: `{"jsonrpc":"2.0","id":"1","error":{"code":-32603,"message":"GitLab API error: 401 Unauthorized\n{\"error\":\"invalid_token\"}"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: "GitLab API error: 401 Unauthorized\n{\"error\":\"invalid_token\"}"},
		},
		{
			name: "invalid JSON",
			body: `not json at all`,
		},
		{
			name: "JSON that is not an object",
			body: `[{"error":{"code":-32603,"message":"x"}}]`,
		},
		{
			name: "valid JSON without error field",
			body: `{"jsonrpc":"2.0","id":"1"}`,
		},
		{
			name: "long error message is preserved in full",
			body: `{"jsonrpc":"2.0","id":"1","error":{"code":-32603,"message":"` + strings.Repeat("a", 300) + `"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: strings.Repeat("a", 300)},
		},
		{
			name: "error with zero code",
			body: `{"jsonrpc":"2.0","id":"1","error":{"code":0,"message":"unknown error"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: 0, ErrorMessage: "unknown error"},
		},
		{
			name: "leading whitespace before the object",
			body: "\n {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}",
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32601, ErrorMessage: "Method not found"},
		},
		{
			name: "null error is not an error",
			body: `{"jsonrpc":"2.0","id":1,"error":null,"result":{}}`,
		},
		{
			name: "non-object error is not an error",
			body: `{"jsonrpc":"2.0","id":1,"error":"boom"}`,
		},
		{
			name: "non-JSON-RPC body with a false error flag",
			body: `{"error":false,"items":[]}`,
		},
		{
			name: "first of duplicate error keys wins",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"first"},"error":null}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: "first"},
		},
		{
			name: "non-integer code is ignored",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":"-32603","message":"x"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorMessage: "x"},
		},
		{
			name: "tool result with isError true",
			body: `{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"404 Not Found"}],"isError":true}}`,
			want: ParsedMCPResponse{IsToolError: true},
		},
		{
			name: "tool result with isError before content",
			body: `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"boom"}]}}`,
			want: ParsedMCPResponse{IsToolError: true},
		},
		{
			name: "tool result with isError false",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}],"isError":false}}`,
		},
		{
			name: "tool result without isError",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}`,
		},
		{
			name: "isError as a string is not a tool error",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":"true"}}`,
		},
		{
			name: "nested isError in structured content is not a tool error",
			body: `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"isError":true},"content":[]}}`,
		},
		{
			name: "isError inside result text is not a tool error",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"isError\":true}"}]}}`,
		},
		{
			name: "first of duplicate isError keys wins",
			body: `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"isError":true}}`,
		},
		{
			name: "non-object result is not a tool error",
			body: `{"jsonrpc":"2.0","id":1,"result":[{"isError":true}]}`,
		},
		{
			name: "error member after a result without isError still counts",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[]},"error":{"code":-32603,"message":"boom"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: "boom"},
		},
		{
			name: "truncated right after isError true",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":true`,
			want: ParsedMCPResponse{IsToolError: true},
		},
		{
			name: "truncated inside isError true",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[],"isError":tru`,
		},
		{
			name: "truncated inside result content before isError",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + strings.Repeat("a", 600),
		},
		{
			name: "nested error key in result is not an error",
			body: `{"jsonrpc":"2.0","id":1,"result":{"error":{"code":1,"message":"x"}}}`,
		},
		{
			name: "data member before message",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32042,"data":{"elicitations":[]},"message":"URL required"}}`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32042, ErrorMessage: "URL required"},
		},
		// Truncated bodies, as the audit middleware's fixed-size prefix produces.
		{
			name: "truncated inside the message keeps the code",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"aaaa`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603},
		},
		{
			name: "truncated after the message keeps code and message",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"boom","data":{"x":"yyy`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603, ErrorMessage: "boom"},
		},
		{
			name: "truncated inside the code digits drops the code",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-320`,
			want: ParsedMCPResponse{HasError: true},
		},
		{
			name: "truncated right after the code still keeps it",
			body: `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,`,
			want: ParsedMCPResponse{HasError: true, ErrorCode: -32603},
		},
		{
			name: "truncated right after the error object opens",
			body: `{"jsonrpc":"2.0","id":1,"error":{`,
			want: ParsedMCPResponse{HasError: true},
		},
		{
			name: "truncated before the error value",
			body: `{"jsonrpc":"2.0","id":1,"error":`,
		},
		{
			name: "truncated inside the error key",
			body: `{"jsonrpc":"2.0","id":1,"err`,
		},
		{
			name: "truncated inside a large result",
			body: `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + strings.Repeat("a", 600),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, &tt.want, ParseMCPResponse([]byte(tt.body)))
		})
	}
}
