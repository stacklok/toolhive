// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func BenchmarkParsingMiddlewareLargeParams(b *testing.B) {
	const recordCount = 1024
	const record = `{"title":"Review MCP client configuration","tags":["mcp","configuration"],"metadata":{"priority":2,"active":true,"owner":"infrastructure"}}`
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"index_documents","arguments":{"documents":[` +
		strings.Repeat(record+",", recordCount-1) + record + `]}}}`

	handler := ParsingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parsed := GetParsedMCPRequest(r.Context())
		if parsed == nil || parsed.Method != "tools/call" || parsed.ResourceID != "index_documents" {
			b.Fatal("request did not parse as a call to index_documents")
		}
		documents, ok := parsed.Arguments["documents"].([]any)
		if !ok || len(documents) != recordCount {
			b.Fatalf("expected %d parsed documents, got %d", recordCount, len(documents))
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		req := httptest.NewRequest(http.MethodPost, "/messages", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			b.Fatalf("parser returned status %d", rec.Code)
		}
	}
}
