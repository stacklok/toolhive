// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

// barrierMethod is a notification the tests send to the fake backend through
// the proxy's own upstream channel. The channel is FIFO, so once the backend
// has seen it, it has seen every message the proxy sent before it.
const barrierMethod = "test/barrier"

// shortRequestTimeout replaces requestTimeout in tests that exercise it.
const shortRequestTimeout = 250 * time.Millisecond

// eventsBackend is a fake stdio backend behind a running proxy. It answers
// nothing on its own: each test reads the requests the proxy forwarded (with
// their composite-key ids) and decides what to send back.
type eventsBackend struct {
	proxy    *HTTPProxy
	port     int
	requests chan *jsonrpc2.Request
	cancels  chan cancelledNotification
	barrier  chan struct{}
}

// startEventsBackend starts a proxy on a free port with an eventsBackend
// behind it. A positive requestTimeout replaces the proxy's; it is set before
// Start, so the test can still run in parallel, which t.Setenv on
// proxyRequestTimeoutEnv would forbid.
func startEventsBackend(t *testing.T, requestTimeout time.Duration, middlewares ...types.NamedMiddleware) *eventsBackend {
	t.Helper()
	port := pickFreePort(t)
	proxy := NewHTTPProxy("127.0.0.1", port, nil, middlewares)
	if requestTimeout > 0 {
		proxy.requestTimeout = requestTimeout
	}
	require.NoError(t, proxy.Start(t.Context()))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = proxy.Stop(stopCtx)
	})
	waitForReady(t, fmt.Sprintf("127.0.0.1:%d", port))

	b := &eventsBackend{
		proxy:    proxy,
		port:     port,
		requests: make(chan *jsonrpc2.Request, 64),
		cancels:  make(chan cancelledNotification, 64),
		barrier:  make(chan struct{}, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go b.run(ctx)
	return b
}

func (b *eventsBackend) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-b.proxy.GetMessageChannel():
			req, ok := msg.(*jsonrpc2.Request)
			if !ok {
				continue
			}
			switch {
			case req.ID.IsValid():
				b.requests <- req
			case req.Method == methodCancelled:
				var c cancelledNotification
				_ = json.Unmarshal(req.Params, &c) // a decode failure shows up as a mismatch
				b.cancels <- c
			case req.Method == barrierMethod:
				b.barrier <- struct{}{}
			}
		}
	}
}

// nextRequest returns the next id-bearing request the backend received, and
// the composite key the proxy sent it with.
func (b *eventsBackend) nextRequest(t *testing.T) (*jsonrpc2.Request, string) {
	t.Helper()
	select {
	case req := <-b.requests:
		ck, ok := req.ID.Raw().(string)
		require.True(t, ok, "the proxy must send a composite-key string id, got %v", req.ID.Raw())
		return req, ck
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the backend to receive a request")
		return nil, ""
	}
}

// nextCancel returns the next notifications/cancelled the backend received.
func (b *eventsBackend) nextCancel(t *testing.T) cancelledNotification {
	t.Helper()
	select {
	case c := <-b.cancels:
		return c
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for notifications/cancelled")
		return cancelledNotification{}
	}
}

// settledCancels returns every notifications/cancelled the proxy has sent so
// far. Call it only once the proxy can no longer send one for the request
// under test (its handler has returned).
func (b *eventsBackend) settledCancels(t *testing.T) []cancelledNotification {
	t.Helper()
	n, err := jsonrpc2.NewNotification(barrierMethod, map[string]any{})
	require.NoError(t, err)
	require.NoError(t, b.proxy.SendMessageToDestination(n))
	select {
	case <-b.barrier:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the backend to drain")
	}
	var out []cancelledNotification
	for {
		select {
		case c := <-b.cancels:
			out = append(out, c)
		default:
			return out
		}
	}
}

func (b *eventsBackend) send(t *testing.T, msg jsonrpc2.Message) {
	t.Helper()
	select {
	case b.proxy.responseCh <- msg:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out sending a backend message to the proxy")
	}
}

func (b *eventsBackend) respond(t *testing.T, req *jsonrpc2.Request) {
	t.Helper()
	resp, err := jsonrpc2.NewResponse(req.ID, map[string]any{"ok": true}, nil)
	require.NoError(t, err)
	b.send(t, resp)
}

// notify sends method tagged with subscriptionID, carrying extra params.
func (b *eventsBackend) notify(t *testing.T, method string, subscriptionID any, extra map[string]any) {
	t.Helper()
	b.send(t, &jsonrpc2.Request{Method: method, Params: subscriptionTag(t, subscriptionID, extra)})
}

func (b *eventsBackend) url() string {
	return fmt.Sprintf("http://127.0.0.1:%d%s", b.port, StreamableHTTPEndpoint)
}

// rpcBody builds a sessionless JSON-RPC request body; id is raw JSON.
func rpcBody(id, method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":%q,"params":%s}`, id, method, params)
}

// openSSE POSTs body accepting SSE and returns the stream's decoded data
// frames on a channel that is closed when the response ends.
func (b *eventsBackend) openSSE(ctx context.Context, t *testing.T, body string) <-chan map[string]any {
	t.Helper()
	resp, reader := postSSE(ctx, t, b.port, "", body)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return collectSSEFrames(reader)
}

// collectSSEFrames reads SSE data frames from r until it ends. A frame that
// is not a JSON object is passed on as {"undecodable": payload}.
func collectSSEFrames(r *bufio.Reader) <-chan map[string]any {
	frames := make(chan map[string]any, subscriptionStreamBufferSize)
	go func() {
		defer close(frames)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			data, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "data:")
			if !ok {
				continue
			}
			var frame map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(data)), &frame) != nil {
				frame = map[string]any{"undecodable": data}
			}
			frames <- frame
		}
	}()
	return frames
}

func nextFrame(t *testing.T, frames <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case frame, ok := <-frames:
		require.True(t, ok, "the stream ended before the expected frame")
		return frame
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for an SSE frame")
		return nil
	}
}

func requireStreamEnded(t *testing.T, frames <-chan map[string]any) {
	t.Helper()
	select {
	case frame, ok := <-frames:
		require.False(t, ok, "unexpected frame: %v", frame)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the stream to end")
	}
}

// subscriptionIDOf returns a notification frame's _meta subscriptionId.
func subscriptionIDOf(t *testing.T, frame map[string]any) any {
	t.Helper()
	params, ok := frame["params"].(map[string]any)
	require.True(t, ok, "frame has no params: %v", frame)
	meta, ok := params["_meta"].(map[string]any)
	require.True(t, ok, "frame has no _meta: %v", frame)
	return meta[subscriptionIDMetaKey]
}

// requireNotification asserts frame is a notification with method.
func requireNotification(t *testing.T, frame map[string]any, method string) {
	t.Helper()
	require.Equal(t, method, frame["method"], "frame: %v", frame)
	require.NotContains(t, frame, "id")
}

// requireFinalResponse asserts frame is the successful response to wantID.
func requireFinalResponse(t *testing.T, frame map[string]any, wantID any) {
	t.Helper()
	require.Equal(t, wantID, frame["id"], "frame: %v", frame)
	require.Contains(t, frame, "result", "frame: %v", frame)
}

type jsonCallResult struct {
	status int
	body   []byte
	err    error
}

// startJSONCall POSTs body accepting only JSON on a goroutine, so the test
// can act while the proxy waits for the backend.
func (b *eventsBackend) startJSONCall(ctx context.Context, body string) <-chan jsonCallResult {
	out := make(chan jsonCallResult, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url(), strings.NewReader(body))
		if err != nil {
			out <- jsonCallResult{err: err}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			out <- jsonCallResult{err: err}
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		out <- jsonCallResult{status: resp.StatusCode, body: data, err: err}
	}()
	return out
}

func awaitJSONCall(t *testing.T, ch <-chan jsonCallResult) jsonCallResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the JSON response")
		return jsonCallResult{}
	}
}

// TestEventsStream_SameIDClientsReceiveOnlyTheirOwnNotifications opens two
// events/stream requests with the same client id. Each receives only the
// notifications the backend tagged with its own composite key, with its own
// id restored in subscriptionId.
func TestEventsStream_SameIDClientsReceiveOnlyTheirOwnNotifications(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		id     string
		wantID any
	}{
		{name: "numeric id", id: `4242`, wantID: float64(4242)},
		{name: "string id", id: `"abc"`, wantID: "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, 0)

			framesA := b.openSSE(t.Context(), t, rpcBody(tt.id, "events/stream", `{"name":"clock-tick","client":"A"}`))
			reqA, ckA := b.nextRequest(t)
			framesB := b.openSSE(t.Context(), t, rpcBody(tt.id, "events/stream", `{"name":"clock-tick","client":"B"}`))
			reqB, ckB := b.nextRequest(t)
			require.NotEqual(t, ckA, ckB, "same-id requests must get distinct composite keys")
			require.Contains(t, string(reqA.Params), `"client":"A"`)
			require.Contains(t, string(reqB.Params), `"client":"B"`)

			for _, method := range []string{"notifications/events/active", "notifications/events/event",
				"notifications/events/heartbeat", "notifications/events/error", "notifications/events/terminated"} {
				b.notify(t, method, ckB, map[string]any{"for": "B"})
				b.notify(t, method, ckA, map[string]any{"for": "A"})
			}
			b.respond(t, reqA)
			b.respond(t, reqB)

			for client, frames := range map[string]<-chan map[string]any{"A": framesA, "B": framesB} {
				for _, method := range []string{"notifications/events/active", "notifications/events/event",
					"notifications/events/heartbeat", "notifications/events/error", "notifications/events/terminated"} {
					frame := nextFrame(t, frames)
					requireNotification(t, frame, method)
					assert.Equal(t, tt.wantID, subscriptionIDOf(t, frame), "client %s", client)
					assert.Equal(t, client, frame["params"].(map[string]any)["for"], "client %s got another stream's %s", client, method)
				}
				requireFinalResponse(t, nextFrame(t, frames), tt.wantID)
				requireStreamEnded(t, frames)
			}
		})
	}
}

// TestEventsStream_NotificationBeforeResponseIsDelivered pins that the route
// exists from the moment the request reaches the backend: notifications sent
// before (and with no gap to) the response are delivered, in order, ahead of
// the response.
func TestEventsStream_NotificationBeforeResponseIsDelivered(t *testing.T) {
	t.Parallel()
	b := startEventsBackend(t, 0)

	frames := b.openSSE(t.Context(), t, rpcBody(`7`, "events/stream", `{"name":"clock-tick"}`))
	req, ck := b.nextRequest(t)
	b.notify(t, "notifications/events/active", ck, nil)
	b.notify(t, "notifications/events/event", ck, map[string]any{"cursor": "c-1"})
	b.respond(t, req)

	active := nextFrame(t, frames)
	requireNotification(t, active, "notifications/events/active")
	assert.Equal(t, float64(7), subscriptionIDOf(t, active))
	event := nextFrame(t, frames)
	requireNotification(t, event, "notifications/events/event")
	assert.Equal(t, "c-1", event["params"].(map[string]any)["cursor"])
	requireFinalResponse(t, nextFrame(t, frames), float64(7))
	requireStreamEnded(t, frames)
}

// TestEventsStream_UnmatchedNotificationsAreDropped pins that a notification
// whose tag names no in-flight stream, an untagged one, and
// notifications/events/list_changed (even tagged with a live key) never reach
// an events/stream. The backend sends them all before one matching event; the
// proxy preserves backend order, so that event being the first frame proves
// the others were dropped.
func TestEventsStream_UnmatchedNotificationsAreDropped(t *testing.T) {
	t.Parallel()
	b := startEventsBackend(t, 0)

	frames := b.openSSE(t.Context(), t, rpcBody(`7`, "events/stream", `{"name":"clock-tick"}`))
	req, ck := b.nextRequest(t)

	b.notify(t, "notifications/events/event", "unknown-session:unknown-token", map[string]any{"leak": true})
	b.notify(t, "notifications/events/event", float64(7), map[string]any{"leak": true})
	b.send(t, &jsonrpc2.Request{Method: "notifications/events/event", Params: json.RawMessage(`{"leak":true}`)})
	b.notify(t, methodEventsListChanged, ck, map[string]any{"leak": true})
	b.send(t, &jsonrpc2.Request{Method: methodEventsListChanged, Params: json.RawMessage(`{}`)})
	b.notify(t, "notifications/events/event", ck, map[string]any{"leak": false})
	b.respond(t, req)

	event := nextFrame(t, frames)
	requireNotification(t, event, "notifications/events/event")
	assert.Equal(t, false, event["params"].(map[string]any)["leak"], "an unmatched notification reached the stream")
	requireFinalResponse(t, nextFrame(t, frames), float64(7))
	requireStreamEnded(t, frames)
}

// TestEventsStream_FinalResultTagRestored pins that the final events/stream
// response, whose result _meta the backend tags with the composite key like
// its notifications, reaches the client with the client's own id in that tag,
// while a tag naming any other key is passed through untouched.
func TestEventsStream_FinalResultTagRestored(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   string
		// tag returns the subscriptionId the backend puts in the result,
		// given the request's composite key.
		tag     func(ck string) any
		wantID  any
		wantTag func(ck string) any
	}{
		{
			name:    "numeric id",
			id:      `4242`,
			tag:     func(ck string) any { return ck },
			wantID:  float64(4242),
			wantTag: func(string) any { return float64(4242) },
		},
		{
			name:    "string id",
			id:      `"abc"`,
			tag:     func(ck string) any { return ck },
			wantID:  "abc",
			wantTag: func(string) any { return "abc" },
		},
		{
			name:    "tag naming another key is untouched",
			id:      `7`,
			tag:     func(ck string) any { return ck + "-other" },
			wantID:  float64(7),
			wantTag: func(ck string) any { return ck + "-other" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, 0)

			frames := b.openSSE(t.Context(), t, rpcBody(tt.id, "events/stream", `{"name":"clock-tick"}`))
			req, ck := b.nextRequest(t)
			b.notify(t, "notifications/events/active", ck, nil)
			resp, err := jsonrpc2.NewResponse(req.ID, map[string]any{
				"resultType": "complete",
				"_meta":      map[string]any{subscriptionIDMetaKey: tt.tag(ck), "other": "kept"},
			}, nil)
			require.NoError(t, err)
			b.send(t, resp)

			active := nextFrame(t, frames)
			requireNotification(t, active, "notifications/events/active")
			assert.Equal(t, tt.wantID, subscriptionIDOf(t, active))

			final := nextFrame(t, frames)
			requireFinalResponse(t, final, tt.wantID)
			result, ok := final["result"].(map[string]any)
			require.True(t, ok, "frame: %v", final)
			assert.Equal(t, "complete", result["resultType"])
			meta, ok := result["_meta"].(map[string]any)
			require.True(t, ok, "frame: %v", final)
			assert.Equal(t, tt.wantTag(ck), meta[subscriptionIDMetaKey])
			assert.Equal(t, "kept", meta["other"])
			requireStreamEnded(t, frames)
		})
	}
}

// TestEventsStream_OverSSEOutlivesRequestTimeout pins the timeout exemption:
// an events/stream SSE response stays open past requestTimeout, is not
// cancelled upstream, and still delivers later notifications and its response.
func TestEventsStream_OverSSEOutlivesRequestTimeout(t *testing.T) {
	t.Parallel()
	b := startEventsBackend(t, shortRequestTimeout)

	frames := b.openSSE(t.Context(), t, rpcBody(`7`, "events/stream", `{"name":"clock-tick"}`))
	req, ck := b.nextRequest(t)

	// Nothing may arrive, neither a timeout error nor a cancel, for several
	// request timeouts.
	select {
	case frame := <-frames:
		require.FailNow(t, "events/stream was ended while idle", "frame: %v", frame)
	case c := <-b.cancels:
		require.FailNow(t, "events/stream was cancelled upstream while idle", "cancel: %+v", c)
	case <-time.After(4 * shortRequestTimeout):
	}

	b.notify(t, "notifications/events/heartbeat", ck, nil)
	requireNotification(t, nextFrame(t, frames), "notifications/events/heartbeat")
	b.respond(t, req)
	requireFinalResponse(t, nextFrame(t, frames), float64(7))
	requireStreamEnded(t, frames)
	assert.Empty(t, b.settledCancels(t))
}

// TestRequestTimeoutCancelsUpstream pins that requests other than an
// events/stream SSE response keep requestTimeout, including events/stream over
// a plain JSON POST, and that a timed-out request is cancelled upstream with
// its composite key.
func TestRequestTimeoutCancelsUpstream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		sse    bool
	}{
		{name: "tools/call over SSE", method: "tools/call", sse: true},
		{name: "tools/call over JSON", method: "tools/call"},
		{name: "events/stream over JSON", method: "events/stream"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, shortRequestTimeout)
			body := rpcBody(`7`, tt.method, `{"name":"clock-tick"}`)

			if tt.sse {
				frames := b.openSSE(t.Context(), t, body)
				_, ck := b.nextRequest(t)
				frame := nextFrame(t, frames)
				assert.Equal(t, float64(7), frame["id"])
				assert.Equal(t, map[string]any{"code": float64(-32000), "message": "Timeout"}, frame["error"])
				assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonTimeout}, b.nextCancel(t))
				return
			}

			res := awaitJSONCall(t, b.startJSONCall(t.Context(), body))
			require.NoError(t, res.err)
			assert.Equal(t, http.StatusGatewayTimeout, res.status)
			_, ck := b.nextRequest(t)
			assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonTimeout}, b.nextCancel(t))
		})
	}
}

// TestAbandonedRequestCancelledUpstream pins that a request the proxy stops
// waiting for before its response is cancelled upstream with its composite
// key: an events/stream the client went away from, and any request when the
// proxy shuts down, on the SSE and the JSON paths. A client leaving any other
// request is TestClientDisconnectNotCancelledUpstream.
func TestAbandonedRequestCancelledUpstream(t *testing.T) {
	t.Parallel()

	stopProxy := func(t *testing.T, b *eventsBackend, _ context.CancelFunc) {
		t.Helper()
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, b.proxy.Stop(stopCtx))
	}
	disconnect := func(_ *testing.T, _ *eventsBackend, cancelClient context.CancelFunc) { cancelClient() }

	tests := []struct {
		name       string
		method     string
		sse        bool
		abandon    func(t *testing.T, b *eventsBackend, cancelClient context.CancelFunc)
		wantReason string
	}{
		{name: "client disconnects from events/stream", method: "events/stream", sse: true,
			abandon: disconnect, wantReason: cancelReasonClientClosed},
		{name: "proxy shuts down under events/stream", method: "events/stream", sse: true,
			abandon: stopProxy, wantReason: cancelReasonShutdown},
		{name: "proxy shuts down under tools/call over JSON", method: "tools/call",
			abandon: stopProxy, wantReason: cancelReasonShutdown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, 0)
			ctx, cancelClient := context.WithCancel(t.Context())
			t.Cleanup(cancelClient)
			body := rpcBody(`7`, tt.method, `{"name":"clock-tick"}`)

			if tt.sse {
				frames := b.openSSE(ctx, t, body)
				_, ck := b.nextRequest(t)
				if tt.method == methodEventsStream {
					b.notify(t, "notifications/events/active", ck, nil)
					requireNotification(t, nextFrame(t, frames), "notifications/events/active")
				}
				tt.abandon(t, b, cancelClient)
				assert.Equal(t, cancelledNotification{RequestID: ck, Reason: tt.wantReason}, b.nextCancel(t))
			} else {
				call := b.startJSONCall(ctx, body)
				_, ck := b.nextRequest(t)
				tt.abandon(t, b, cancelClient)
				assert.Equal(t, cancelledNotification{RequestID: ck, Reason: tt.wantReason}, b.nextCancel(t))
				awaitJSONCall(t, call)
			}
			assert.Empty(t, b.settledCancels(t), "exactly one cancel")
		})
	}
}

// waitRequestDone returns once the proxy has stopped waiting for the request
// it sent the backend as ck. Its handler removes the waiter after deciding
// whether to cancel, and sends any cancel before that, so a later
// settledCancels sees it.
func (b *eventsBackend) waitRequestDone(t *testing.T, ck string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, waiting := b.proxy.waiters.Load(ck)
		return !waiting
	}, 5*time.Second, 5*time.Millisecond, "the proxy kept waiting for %s", ck)
}

// TestClientDisconnectNotCancelledUpstream pins that a client going away from
// a request other than a subscription stream does not cancel it upstream, on
// the SSE and the JSON paths: MCP Streamable HTTP says a disconnect is not a
// cancellation. The backend's late answer is then dropped.
func TestClientDisconnectNotCancelledUpstream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		sse  bool
	}{
		{name: "tools/call over SSE", sse: true},
		{name: "tools/call over JSON"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, 0)
			ctx, cancelClient := context.WithCancel(t.Context())
			t.Cleanup(cancelClient)
			body := rpcBody(`7`, "tools/call", `{"name":"clock-tick"}`)

			var call <-chan jsonCallResult
			if tt.sse {
				b.openSSE(ctx, t, body)
			} else {
				call = b.startJSONCall(ctx, body)
			}
			req, ck := b.nextRequest(t)
			cancelClient()
			b.waitRequestDone(t, ck)
			if call != nil {
				awaitJSONCall(t, call)
			}

			assert.Empty(t, b.settledCancels(t), "a client disconnect must not cancel tools/call upstream")
			b.respond(t, req) // the late answer finds no waiter and is dropped
		})
	}
}

// TestCompletedRequestNotCancelledUpstream pins that a request whose response
// was delivered is never cancelled upstream.
func TestCompletedRequestNotCancelledUpstream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		sse    bool
	}{
		{name: "events/stream ended by the server", method: "events/stream", sse: true},
		{name: "tools/call over SSE", method: "tools/call", sse: true},
		{name: "tools/call over JSON", method: "tools/call"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := startEventsBackend(t, 0)
			body := rpcBody(`7`, tt.method, `{"name":"clock-tick"}`)

			if tt.sse {
				frames := b.openSSE(t.Context(), t, body)
				req, _ := b.nextRequest(t)
				b.respond(t, req)
				requireFinalResponse(t, nextFrame(t, frames), float64(7))
				requireStreamEnded(t, frames)
			} else {
				call := b.startJSONCall(t.Context(), body)
				req, _ := b.nextRequest(t)
				b.respond(t, req)
				res := awaitJSONCall(t, call)
				require.NoError(t, res.err)
				assert.Equal(t, http.StatusOK, res.status)
			}
			assert.Empty(t, b.settledCancels(t))
		})
	}
}

// TestInitializeNeverCancelledUpstream pins that an initialize the proxy gives
// up on is not cancelled upstream, as MCP forbids cancelling initialize.
func TestInitializeNeverCancelledUpstream(t *testing.T) {
	t.Parallel()
	b := startEventsBackend(t, shortRequestTimeout)

	call := b.startJSONCall(t.Context(), rpcBody(`1`, "initialize",
		`{"protocolVersion":"2025-03-26","clientInfo":{"name":"t","version":"0"},"capabilities":{}}`))
	req, _ := b.nextRequest(t)
	require.Equal(t, "initialize", req.Method)

	res := awaitJSONCall(t, call)
	require.NoError(t, res.err)
	assert.Contains(t, string(res.body), "Timeout", "the proxy must have given up on initialize")
	assert.Empty(t, b.settledCancels(t))
}

// TestEventsStream_RefusesOverlongStringID pins that a string id longer than
// maxSubscriptionRequestIDLen is refused with a 400 before it reaches the
// backend, for the methods that open a stream only: every notification of the
// stream carries the id, so a huge one multiplies in the queue.
func TestEventsStream_RefusesOverlongStringID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		method     string
		idLen      int
		wantStatus int
		wantSent   bool
	}{
		{name: "events/stream, id at the limit", method: "events/stream", idLen: maxSubscriptionRequestIDLen, wantStatus: http.StatusOK, wantSent: true},
		{name: "events/stream, id over the limit", method: "events/stream", idLen: maxSubscriptionRequestIDLen + 1, wantStatus: http.StatusBadRequest},
		{name: "tools/list, id over the limit", method: "tools/list", idLen: 4 * maxSubscriptionRequestIDLen, wantStatus: http.StatusOK, wantSent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sent := make(chan string, 4)
			port := pickFreePort(t)
			_, _, cancel := startProxyWithBackend(t, port, func(msg jsonrpc2.Message) {
				if req, ok := msg.(*jsonrpc2.Request); ok {
					sent <- req.Method
				}
			})
			t.Cleanup(cancel)

			status, body := postJSONRPC(t, fmt.Sprintf("http://127.0.0.1:%d%s", port, StreamableHTTPEndpoint),
				"application/json, text/event-stream",
				`{"jsonrpc":"2.0","id":"`+strings.Repeat("a", tt.idLen)+`","method":"`+tt.method+`","params":{"name":"x"}}`)

			assert.Equal(t, tt.wantStatus, status, "body: %.200s", body)
			if tt.wantSent {
				select {
				case got := <-sent:
					assert.Equal(t, tt.method, got)
				case <-time.After(5 * time.Second):
					t.Fatal("the request did not reach the backend")
				}
			} else {
				assert.Empty(t, sent, "a refused request must never reach the backend")
			}
		})
	}
}

// syncBuffer is a bytes.Buffer safe for the auditor's writes and the test's reads.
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

// TestEventsStream_ClientLeftAudit pins the audit record of an events/stream
// whose client leaves, behind the MCP parser as in a real chain. Before any
// frame, the stream is audited once as a failure, not a success (its 200
// header is already sent), and gets no synthetic error. After its first frame,
// it keeps the record written then: closing a push stream is not a failure.
func TestEventsStream_ClientLeftAudit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		firstFrame  bool
		wantOutcome string
	}{
		{name: "before the first frame", wantOutcome: audit.OutcomeFailure},
		{name: "after the first frame", firstFrame: true, wantOutcome: audit.OutcomeSuccess},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logs := &syncBuffer{}
			auditor, err := audit.NewAuditorWithTransport(&audit.Config{}, "streamable-http",
				audit.WithLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.Level(-100)}))))
			require.NoError(t, err)
			b := startEventsBackend(t, 0,
				types.NamedMiddleware{Name: "audit", Function: auditor.Middleware},
				types.NamedMiddleware{Name: mcp.ParserMiddlewareType, Function: mcp.ParsingMiddleware})

			ctx, cancelClient := context.WithCancel(t.Context())
			t.Cleanup(cancelClient)
			frames := b.openSSE(ctx, t, rpcBody(`7`, "events/stream", `{"name":"clock-tick"}`))
			_, ck := b.nextRequest(t)
			if tt.firstFrame {
				b.notify(t, "notifications/events/active", ck, nil)
				nextFrame(t, frames)
			}
			cancelClient()
			assert.Equal(t, ck, b.nextCancel(t).RequestID, "the stream is cancelled upstream")
			b.waitRequestDone(t, ck)

			require.Eventually(t, func() bool { return len(auditRecords(t, logs.String())) > 0 },
				5*time.Second, 10*time.Millisecond, "the stream's audit record")
			assert.Never(t, func() bool { return len(auditRecords(t, logs.String())) > 1 },
				100*time.Millisecond, 10*time.Millisecond, "a second record")
			records := auditRecords(t, logs.String())
			require.Len(t, records, 1, "logs: %s", logs)
			assert.Equal(t, audit.EventTypeMCPEventSubscribe, records[0]["type"])
			assert.Equal(t, tt.wantOutcome, records[0]["outcome"])
		})
	}
}

// TestToolCall_ErrorOverSSEAudited pins the audit record of a tools/call that
// the server answers with a JSON-RPC error, behind the MCP parser as in a real
// chain. A client that accepts SSE, as MCP clients do, gets the answer as an
// event stream, and the call is still an application error, not a success.
func TestToolCall_ErrorOverSSEAudited(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	auditor, err := audit.NewAuditorWithTransport(&audit.Config{}, "streamable-http",
		audit.WithLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.Level(-100)}))))
	require.NoError(t, err)
	b := startEventsBackend(t, 0,
		types.NamedMiddleware{Name: "audit", Function: auditor.Middleware},
		types.NamedMiddleware{Name: mcp.ParserMiddlewareType, Function: mcp.ParsingMiddleware})

	frames := b.openSSE(t.Context(), t, rpcBody(`7`, "tools/call", `{"name":"clock-tick"}`))
	req, _ := b.nextRequest(t)
	resp, err := jsonrpc2.NewResponse(req.ID, nil, jsonrpc2.NewError(-32000, "backend refused"))
	require.NoError(t, err)
	b.send(t, resp)
	require.Contains(t, nextFrame(t, frames), "error")
	requireStreamEnded(t, frames)

	require.Eventually(t, func() bool { return len(auditRecords(t, logs.String())) > 0 },
		5*time.Second, 10*time.Millisecond, "the call's audit record")
	record := auditRecords(t, logs.String())[0]
	assert.Equal(t, audit.EventTypeMCPToolCall, record["type"])
	assert.Equal(t, audit.OutcomeApplicationError, record["outcome"])
}

// auditRecords returns the audit records among the JSON log lines in logs.
func auditRecords(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil && record["outcome"] != nil {
			records = append(records, record)
		}
	}
	return records
}

// TestEventsStream_BigIntegerIDKeptExact pins that an id above 2^53 reaches
// the client exact in every frame, read on the raw wire: decoding into
// map[string]any would hide a rounding.
func TestEventsStream_BigIntegerIDKeptExact(t *testing.T) {
	t.Parallel()
	const id = `9007199254740993`
	b := startEventsBackend(t, 0)

	resp, reader := postSSE(t.Context(), t, b.port, "", rpcBody(id, "events/stream", `{"name":"clock-tick"}`))
	t.Cleanup(func() { _ = resp.Body.Close() })
	req, ck := b.nextRequest(t)
	b.notify(t, "notifications/events/active", ck, nil)
	final, err := jsonrpc2.NewResponse(req.ID, map[string]any{
		"_meta": map[string]any{subscriptionIDMetaKey: ck},
	}, nil)
	require.NoError(t, err)
	b.send(t, final)

	body, err := io.ReadAll(reader)
	require.NoError(t, err)
	var frames []string
	for _, line := range strings.Split(string(body), "\n") {
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			frames = append(frames, strings.TrimSpace(data))
		}
	}
	require.Len(t, frames, 2, "body: %s", body)
	assert.Contains(t, frames[0], `"`+subscriptionIDMetaKey+`":`+id)
	assert.Contains(t, frames[1], `"id":`+id)
	assert.Contains(t, frames[1], `"`+subscriptionIDMetaKey+`":`+id)
}
