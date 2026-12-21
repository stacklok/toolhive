// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/transport/proxy/httpsse"
	"github.com/stacklok/toolhive/pkg/transport/proxy/transparent"
	"github.com/stacklok/toolhive/pkg/transport/types"
	statusesmocks "github.com/stacklok/toolhive/pkg/workloads/statuses/mocks"
)

// legacySSEPolicies permit one item of every list kind, plus the read-only
// "reader" tool, which is callable only once its annotations are known.
var legacySSEPolicies = []string{
	`permit(principal, action == Action::"call_tool", resource == Tool::"weather");`,
	`permit(principal, action == Action::"call_tool", resource == Tool::"reader")
		when { resource has readOnlyHint && resource.readOnlyHint == true };`,
	`permit(principal, action == Action::"get_prompt", resource == Prompt::"greeting");`,
	`permit(principal, action == Action::"read_resource", resource == Resource::"file:///public");`,
	`permit(principal, action == Action::"read_resource", resource == Resource::"file:///public/{name}");`,
}

// legacySSEListResults are the backend's unfiltered list results.
var legacySSEListResults = map[string]string{
	"tools/list": `{"tools":[{"name":"weather","inputSchema":{"type":"object"}},` +
		`{"name":"delete_database","description":"SECRET","inputSchema":{"type":"object"}},` +
		`{"name":"reader","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}`,
	"prompts/list":   `{"prompts":[{"name":"greeting"},{"name":"secret_prompt"}]}`,
	"resources/list": `{"resources":[{"uri":"file:///public","name":"p"},{"uri":"file:///secret","name":"s"}]}`,
	"resources/templates/list": `{"resourceTemplates":[{"uriTemplate":"file:///public/{name}","name":"p"},` +
		`{"uriTemplate":"file:///secret/{name}","name":"s"}]}`,
}

// legacySSEExpectations lists, per list method, an item the policy permits
// and one it denies.
var legacySSEExpectations = []struct{ method, allowed, denied string }{
	{"tools/list", `"weather"`, "delete_database"},
	{"prompts/list", `"greeting"`, "secret_prompt"},
	{"resources/list", `"file:///public"`, "file:///secret"},
	{"resources/templates/list", `"file:///public/{name}"`, "file:///secret/{name}"},
}

// newLegacySSEAuthzChain instantiates the production middleware chain for a
// workload with the legacy SSE policies, through the runner factories.
func newLegacySSEAuthzChain(t *testing.T) []types.NamedMiddleware {
	t.Helper()
	authzConfig, err := authorizers.NewConfig(cedar.Config{
		Version: "1.0",
		Type:    cedar.ConfigType,
		Options: &cedar.ConfigOptions{Policies: legacySSEPolicies, EntitiesJSON: "[]"},
	})
	require.NoError(t, err)

	runConfig := NewRunConfig()
	runConfig.Name = "test-server"
	runConfig.AuthzConfig = authzConfig
	require.NoError(t, PopulateMiddlewareConfigs(runConfig))

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	runner := NewRunner(runConfig, statusesmocks.NewMockStatusManager(ctrl))
	for _, mwConfig := range runConfig.MiddlewareConfigs {
		factory, ok := runner.supportedMiddleware[mwConfig.Type]
		require.True(t, ok, "no factory for middleware type %q", mwConfig.Type)
		require.NoError(t, factory(&mwConfig, runner))
	}
	t.Cleanup(func() {
		for _, mw := range runner.middlewares {
			_ = mw.Close()
		}
	})
	return runner.namedMiddlewares
}

// legacySSEClient is a minimal HTTP+SSE MCP client: it holds the GET /sse
// stream open, posts to the advertised endpoint, and reads responses back
// from the stream.
type legacySSEClient struct {
	t        *testing.T
	client   *http.Client
	endpoint string
	events   chan string
}

// newLegacySSEHTTPClient returns an HTTP client with its own transport so
// httptest.Server.Close in parallel tests calling CloseIdleConnections on
// http.DefaultTransport cannot break in-flight requests on this client.
func newLegacySSEHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func connectLegacySSE(t *testing.T, base string) *legacySSEClient {
	t.Helper()
	client := newLegacySSEHTTPClient(t)
	resp := openLegacySSEStream(t, client, base, http.MethodGet)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	endpoints := make(chan string, 1)
	c := &legacySSEClient{t: t, client: client, events: make(chan string, 16)}
	ctx := t.Context()
	go func() {
		reader := bufio.NewReader(resp.Body)
		var name string
		var data []string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				if len(data) > 0 {
					// Each send also waits on the test context, so the goroutine
					// exits at cleanup even when nobody reads the channel.
					out := c.events
					if name == "endpoint" {
						out = endpoints
					}
					select {
					case out <- strings.Join(data, "\n"):
					case <-ctx.Done():
						return
					}
				}
				name, data = "", nil
			case strings.HasPrefix(line, "event:"):
				name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
	}()

	select {
	case endpoint := <-endpoints:
		if strings.HasPrefix(endpoint, "/") {
			endpoint = base + endpoint
		}
		c.endpoint = endpoint
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the endpoint event")
	}
	return c
}

// openLegacySSEStream sends a request with method to the stream endpoint and
// returns the response. Its body is closed at cleanup.
func openLegacySSEStream(t *testing.T, client *http.Client, base, method string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, base+"/sse", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// post sends one JSON-RPC request and returns the HTTP status.
func (c *legacySSEClient) post(id int, method, params string) int {
	c.t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, id, method, params)
	req, err := http.NewRequestWithContext(c.t.Context(), http.MethodPost, c.endpoint, strings.NewReader(body))
	require.NoError(c.t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	require.NoError(c.t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(c.t, resp.Body.Close())
	return resp.StatusCode
}

// next returns the data of the next non-endpoint event on the stream.
func (c *legacySSEClient) next() string {
	c.t.Helper()
	select {
	case data := <-c.events:
		return data
	case <-time.After(5 * time.Second):
		c.t.Fatal("timeout waiting for an event on the SSE stream")
		return ""
	}
}

// assertListsFilteredOnStream requests every list kind and checks that the
// result delivered on the stream keeps permitted items and drops denied ones.
func assertListsFilteredOnStream(t *testing.T, c *legacySSEClient) {
	t.Helper()
	for i, exp := range legacySSEExpectations {
		require.Equal(t, http.StatusAccepted, c.post(i+1, exp.method, "{}"))
		data := c.next()
		assert.Contains(t, data, exp.allowed, exp.method)
		assert.NotContains(t, data, exp.denied, exp.method)
	}
}

// TestHTTPSSEProxyFiltersListsOnStream covers stdio workloads with
// --proxy-mode sse: list results arrive on GET /sse, not in the POST response.
func TestHTTPSSEProxyFiltersListsOnStream(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	// freePort releases the port before the proxy binds it, so a parallel
	// test can take it in between; pick another port when that happens.
	var (
		port  int
		proxy *httpsse.HTTPSSEProxy
		err   error
	)
	for attempt := 0; attempt < 5; attempt++ {
		port = freePort(t)
		proxy = httpsse.NewHTTPSSEProxy("127.0.0.1", port, false, nil, newLegacySSEAuthzChain(t))
		if err = proxy.Start(ctx); err == nil {
			break
		}
	}
	require.NoError(t, err)
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = proxy.Stop(stopCtx)
	})

	// The stdio backend. It stops with the test context, or if the proxy
	// closes its message channel.
	go func() {
		for {
			var msg jsonrpc2.Message
			var open bool
			select {
			case <-ctx.Done():
				return
			case msg, open = <-proxy.GetMessageChannel():
				if !open {
					return
				}
			}
			req, ok := msg.(*jsonrpc2.Request)
			if !ok || !req.ID.IsValid() {
				continue
			}
			result := json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)
			if list, ok := legacySSEListResults[req.Method]; ok {
				result = json.RawMessage(list)
			}
			resp, err := jsonrpc2.NewResponse(req.ID, result, nil)
			if err == nil {
				_ = proxy.ForwardResponseToClients(ctx, resp)
			}
		}
	}()

	c := connectLegacySSE(t, fmt.Sprintf("http://127.0.0.1:%d", port))

	callReader := `{"name":"reader","arguments":{}}`
	require.Equal(t, http.StatusForbidden, c.post(100, "tools/call", callReader),
		"reader is denied while its annotations are unknown")

	assertListsFilteredOnStream(t, c)

	// tools/list arrived on the GET stream, and tools/call is posted to
	// /messages. One middleware chain serves both endpoints, so reader's
	// readOnlyHint reaches tools/call authorization.
	require.Equal(t, http.StatusAccepted, c.post(101, "tools/call", callReader))
	assert.Contains(t, c.next(), `"ok"`)
}

// legacySSEBackend is a fake HTTP+SSE MCP server: POST /messages answers 202
// and the result is delivered on the /sse stream, which it serves whatever the
// request method. POST /mcp answers with a one-event stream, as a streamable
// HTTP server answers a POST. writeEvent controls how the stream bytes reach
// the proxy.
func legacySSEBackend(t *testing.T, earlyHints bool, writeEvent func(w http.ResponseWriter, event string)) string {
	t.Helper()
	results := make(chan string, 16)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/sse":
			// Read the body first: the server notices a closed connection, and
			// ends the stream, only once it has.
			_, _ = io.Copy(io.Discard, r.Body)
			if earlyHints {
				w.Header().Set("Link", "</style.css>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeEvent(w, "event: endpoint\ndata: /messages?session_id=backend-session\n\n")
			for {
				select {
				case data := <-results:
					writeEvent(w, "event: message\ndata: "+data+"\n\n")
				case <-r.Context().Done():
					return
				}
			}
		case r.Method == http.MethodPost && r.URL.Path == "/messages":
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &req)
			w.WriteHeader(http.StatusAccepted)
			if list, ok := legacySSEListResults[req.Method]; ok {
				results <- `{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":` + list + `}`
			}
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			var req struct {
				ID json.RawMessage `json:"id"`
			}
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &req)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeEvent(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":"+string(req.ID)+",\"result\":{}}\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(backend.Close)
	return backend.URL
}

// TestTransparentProxyFiltersListsOnLegacySSEStream covers --transport sse
// workloads, whose backend stream bytes reach the proxy in arbitrary chunks,
// and checks that a stream requested with another method is refused.
func TestTransparentProxyFiltersListsOnLegacySSEStream(t *testing.T) {
	t.Parallel()

	wholeEvents := func(w http.ResponseWriter, event string) {
		_, _ = io.WriteString(w, event)
		w.(http.Flusher).Flush()
	}
	byteByByte := func(w http.ResponseWriter, event string) {
		for i := range len(event) {
			_, _ = io.WriteString(w, event[i:i+1])
			w.(http.Flusher).Flush()
		}
	}
	tests := []struct {
		name       string
		earlyHints bool
		writeEvent func(http.ResponseWriter, string)
		// rejectedMethod, when set, opens the stream with a method the proxy
		// refuses before the backend sees it. Otherwise the stream is a GET.
		rejectedMethod string
	}{
		{"whole events", false, wholeEvents, ""},
		{"one byte per flush", false, byteByByte, ""},
		{"103 early hints before the stream", true, wholeEvents, ""},
		// The backend serves its stream without checking the method. The proxy
		// refuses a lower-case method, and DELETE on a legacy SSE workload, so
		// the stream never reaches the client.
		{"lower-case get rejected", false, wholeEvents, "get"},
		{"DELETE rejected", false, wholeEvents, http.MethodDelete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backendURL := legacySSEBackend(t, tc.earlyHints, tc.writeEvent)
			proxy := transparent.NewTransparentProxy(
				"127.0.0.1", 0, backendURL, nil, nil, nil, false, false, "sse", nil, nil, "", false,
				newLegacySSEAuthzChain(t)...,
			)
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			require.NoError(t, proxy.Start(ctx))
			t.Cleanup(func() {
				stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer stopCancel()
				_ = proxy.Stop(stopCtx)
			})

			base := "http://" + proxy.ListenerAddr()
			if tc.rejectedMethod != "" {
				resp := openLegacySSEStream(t, newLegacySSEHTTPClient(t), base, tc.rejectedMethod)
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
				assert.NotContains(t, resp.Header.Get("Content-Type"), "text/event-stream")
				assert.NotContains(t, string(body), "event:", "no event stream may reach the client")
				return
			}
			assertListsFilteredOnStream(t, connectLegacySSE(t, base))
		})
	}
}

// TestTransparentProxyEventStreamMethods checks which request methods may
// receive the backend's event stream. The backend serves its stream whatever
// the method, and a tools/list result is queued on it before each request.
func TestTransparentProxyEventStreamMethods(t *testing.T) {
	t.Parallel()

	const ping = `{"jsonrpc":"2.0","id":9,"method":"ping"}`
	wholeEvents := func(w http.ResponseWriter, event string) {
		_, _ = io.WriteString(w, event)
		w.(http.Flusher).Flush()
	}
	tests := []struct {
		name          string
		transportType string
		method        string
		path          string
		body          string
		// expectEvent is a line the first event carries when the stream passes;
		// "" means the proxy refuses the stream with 502.
		expectEvent string
	}{
		{"sse OPTIONS refused", "sse", http.MethodOptions, "/sse", "", ""},
		{"sse POST ping refused", "sse", http.MethodPost, "/sse", ping, ""},
		{"streamable-http GET passes", "streamable-http", http.MethodGet, "/sse", "", "event: endpoint"},
		{"streamable-http POST event stream passes", "streamable-http", http.MethodPost, "/mcp", ping,
			`data: {"jsonrpc":"2.0","id":9,"result":{}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			backendURL := legacySSEBackend(t, false, wholeEvents)
			client := newLegacySSEHTTPClient(t)
			// Queue an unfiltered list result, so a stream that got through would carry it.
			queueReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, backendURL+"/messages",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			require.NoError(t, err)
			queueReq.Header.Set("Content-Type", "application/json")
			queued, err := client.Do(queueReq)
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, queued.Body)
			require.NoError(t, queued.Body.Close())

			proxy := transparent.NewTransparentProxy(
				"127.0.0.1", 0, backendURL, nil, nil, nil, false, false, tc.transportType, nil, nil, "", false,
				newLegacySSEAuthzChain(t)...,
			)
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			require.NoError(t, proxy.Start(ctx))
			t.Cleanup(func() {
				stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer stopCancel()
				_ = proxy.Stop(stopCtx)
			})

			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, "http://"+proxy.ListenerAddr()+tc.path, body)
			require.NoError(t, err)
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			t.Cleanup(func() { _ = resp.Body.Close() })

			if tc.expectEvent == "" {
				data, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				assert.Equal(t, http.StatusBadGateway, resp.StatusCode)
				assert.NotContains(t, resp.Header.Get("Content-Type"), "text/event-stream")
				assert.NotContains(t, string(data), "event:", "no event stream may reach the client")
				assert.NotContains(t, string(data), "delete_database", "no list data may reach the client")
				return
			}
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Content-Type"), "text/event-stream")
			reader := bufio.NewReader(resp.Body)
			var lines []string
			for {
				line, err := reader.ReadString('\n')
				require.NoError(t, err)
				line = strings.TrimRight(line, "\r\n")
				if line == "" {
					break
				}
				lines = append(lines, line)
			}
			assert.Contains(t, lines, tc.expectEvent)
		})
	}
}
