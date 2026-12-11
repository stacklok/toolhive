// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestMiddlewareAuditsPanicsAndAbortedResponses(t *testing.T) {
	t.Parallel()

	t.Run("ErrAbortHandler logs failure outcome and re-panics", func(t *testing.T) {
		t.Parallel()
		auditor, logBuf := newBufferAuditor(t)

		abortingHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			panic(http.ErrAbortHandler)
		})

		assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
			auditor.Middleware(abortingHandler).ServeHTTP(httptest.NewRecorder(), newToolsCallRequest())
		})

		events := decodeAuditEvents(t, logBuf)
		require.Len(t, events, 1, "aborted response must still produce an audit event")
		assert.Equal(t, OutcomeFailure, events[0]["outcome"],
			"a 200 response aborted mid-write must not be recorded as success")
	})

	t.Run("handler panic logs error outcome and re-panics", func(t *testing.T) {
		t.Parallel()
		auditor, logBuf := newBufferAuditor(t)

		panickingHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			panic("unexpected boom")
		})

		assert.PanicsWithValue(t, "unexpected boom", func() {
			auditor.Middleware(panickingHandler).ServeHTTP(httptest.NewRecorder(), newToolsCallRequest())
		})

		events := decodeAuditEvents(t, logBuf)
		require.Len(t, events, 1, "panicking handler must still produce an audit event")
		assert.Equal(t, OutcomeError, events[0]["outcome"])
	})

	t.Run("aborted response preserves body omission reasons", func(t *testing.T) {
		t.Parallel()
		auditor, logBuf := newBufferAuditorWithConfig(t, &Config{
			IncludeRequestData:  true,
			IncludeResponseData: true,
			MaxDataSize:         10,
		})
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("abcdefghijk"))
		recorder := httptest.NewRecorder()
		handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, err := w.Write([]byte("abcdef"))
			require.NoError(t, err)
			_, err = w.Write([]byte("ghijk"))
			require.NoError(t, err)
			panic(http.ErrAbortHandler)
		})

		assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
			auditor.Middleware(handler).ServeHTTP(recorder, req)
		})

		assert.Equal(t, "abcdefghijk", recorder.Body.String())
		events := decodeAuditEvents(t, logBuf)
		require.Len(t, events, 1)
		assert.Equal(t, OutcomeFailure, events[0]["outcome"])
		assert.NotContains(t, events[0], "data")
		extra := events[0]["metadata"].(map[string]any)["extra"].(map[string]any)
		assert.Equal(t, "max_data_size_exceeded", extra["request_body_omitted_reason"])
		assert.Equal(t, "max_data_size_exceeded", extra["response_body_omitted_reason"])
		assert.NotContains(t, extra, MetadataExtraKeyResponseSize)
	})

	t.Run("client disconnecting mid-response through reverse proxy is audited", func(t *testing.T) {
		t.Parallel()

		auditor, err := NewAuditorWithTransport(&Config{Component: "test"}, "streamable-http")
		require.NoError(t, err)
		logBuf := &syncBuffer{}
		auditor.auditLogger = NewAuditLogger(logBuf)

		clientDisconnected := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("chunk1\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}

			select {
			case <-clientDisconnected:
			case <-r.Context().Done():
				return
			}

			// Write enough data after the client disconnects to trigger a
			// write error in ReverseProxy, which panics with http.ErrAbortHandler.
			chunk := bytes.Repeat([]byte("x"), 64*1024)
			for range 64 {
				if _, writeErr := w.Write(chunk); writeErr != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		}))
		t.Cleanup(upstream.Close)

		upstreamURL, err := url.Parse(upstream.URL)
		require.NoError(t, err)
		proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
		proxy.FlushInterval = -1

		// Mirror pkg/recovery: re-panic http.ErrAbortHandler so net/http aborts cleanly.
		repanicAbort := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if rec := recover(); rec != nil {
						if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
							panic(http.ErrAbortHandler)
						}
						http.Error(w, "internal server error", http.StatusInternalServerError)
					}
				}()
				next.ServeHTTP(w, r)
			})
		}

		proxyServer := httptest.NewServer(auditor.Middleware(repanicAbort(proxy)))
		t.Cleanup(proxyServer.Close)

		httpClient := &http.Client{
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, proxyServer.URL+"/mcp", nil)
		require.NoError(t, err)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)

		// Read the first chunk, then disconnect abruptly before the response finishes.
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		require.NoError(t, err)
		assert.Equal(t, "chunk1\n", line)
		require.NoError(t, resp.Body.Close())
		httpClient.CloseIdleConnections()
		close(clientDisconnected)

		require.Eventually(t, func() bool {
			return strings.TrimSpace(logBuf.String()) != ""
		}, 5*time.Second, 10*time.Millisecond, "expected audit event after client disconnect")

		events := decodeAuditEvents(t, bytes.NewBufferString(logBuf.String()))
		require.Len(t, events, 1)
		assert.Equal(t, OutcomeFailure, events[0]["outcome"],
			"aborted proxied response must be recorded with failure outcome")
	})
}
