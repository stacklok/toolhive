// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// subscriptionTag builds notification params tagged with subscriptionID under
// subscriptionIDMetaKey, merged with extra.
func subscriptionTag(t *testing.T, subscriptionID any, extra map[string]any) json.RawMessage {
	t.Helper()
	params := map[string]any{"_meta": map[string]any{subscriptionIDMetaKey: subscriptionID}}
	for k, v := range extra {
		params[k] = v
	}
	data, err := json.Marshal(params)
	require.NoError(t, err)
	return data
}

// taggedNotification builds a notification with method, tagged with
// subscriptionID (see subscriptionTag).
func taggedNotification(t *testing.T, method string, subscriptionID any) *jsonrpc2.Request {
	t.Helper()
	return &jsonrpc2.Request{Method: method, Params: subscriptionTag(t, subscriptionID, nil)}
}

// registerStream registers a subscription stream for an events/stream request
// with id under ck in p's registry, and removes it at the end of the test.
func registerStream(t *testing.T, p *HTTPProxy, ck string, id jsonrpc2.ID) *subscriptionStream {
	t.Helper()
	s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: id, Method: methodEventsStream})
	require.NotNil(t, s)
	undo := p.subStreams.registerHook(s)(ck)
	t.Cleanup(undo)
	return s
}

// decodedParams returns m's params decoded as a JSON object.
func decodedParams(t *testing.T, m jsonrpc2.Message) map[string]any {
	t.Helper()
	req, ok := m.(*jsonrpc2.Request)
	require.True(t, ok, "expected a *jsonrpc2.Request, got %T", m)
	var params map[string]any
	require.NoError(t, json.Unmarshal(req.Params, &params))
	return params
}

// cancelledNotification is the params of a notifications/cancelled the proxy
// sends upstream.
type cancelledNotification struct {
	RequestID string `json:"requestId"`
	Reason    string `json:"reason"`
}

// requireCancelled asserts m is a notifications/cancelled and returns its params.
func requireCancelled(t *testing.T, m jsonrpc2.Message) cancelledNotification {
	t.Helper()
	req, ok := m.(*jsonrpc2.Request)
	require.True(t, ok, "expected a *jsonrpc2.Request, got %T", m)
	require.Equal(t, methodCancelled, req.Method)
	require.False(t, req.ID.IsValid(), "notifications/cancelled must be a notification")
	var c cancelledNotification
	require.NoError(t, json.Unmarshal(req.Params, &c))
	return c
}

// recvUpstream receives the next message p sent to its backend.
func recvUpstream(t *testing.T, p *HTTPProxy) jsonrpc2.Message {
	t.Helper()
	select {
	case m := <-p.messageCh:
		return m
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for a message to the backend")
		return nil
	}
}

// sendFromBackend delivers msg to p as if its backend had sent it.
func sendFromBackend(t *testing.T, p *HTTPProxy, msg jsonrpc2.Message) {
	t.Helper()
	select {
	case p.responseCh <- msg:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out sending a backend message to the proxy")
	}
}

// syncDispatcher returns once p's running dispatchResponses has finished with
// every backend message sent before the call: it routes a notification to a
// stream of its own and waits for it, and the dispatcher handles messages one
// at a time, in order.
func syncDispatcher(t *testing.T, p *HTTPProxy) {
	t.Helper()
	const ck = "sync:dispatcher"
	s := registerStream(t, p, ck, jsonrpc2.StringID("sync"))
	sendFromBackend(t, p, taggedNotification(t, "notifications/events/heartbeat", ck))
	select {
	case <-s.deliver:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the dispatcher")
	}
}

// waitClosed fails the test unless ch is closed within a bounded time.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for "+what)
	}
}

func TestNewSubscriptionStreamFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		method     string
		id         jsonrpc2.ID
		wantStream bool
	}{
		{name: "events/stream with a numeric id", method: "events/stream", id: jsonrpc2.Int64ID(7), wantStream: true},
		{name: "events/stream with a string id", method: "events/stream", id: jsonrpc2.StringID("abc"), wantStream: true},
		{name: "tools/call", method: "tools/call", id: jsonrpc2.Int64ID(1)},
		{name: "events/poll", method: "events/poll", id: jsonrpc2.Int64ID(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: tt.id, Method: tt.method})
			if !tt.wantStream {
				assert.Nil(t, s)
				assert.Nil(t, s.messages(), "a nil stream's delivery channel must never be selected")
				assert.Nil(t, s.ended(), "a nil stream's end channel must never be selected")
				assert.Nil(t, newSubscriptionStreamRegistry().registerHook(s), "no route for a request without a stream")
				return
			}
			require.NotNil(t, s)
			assert.Equal(t, tt.id, s.originalID)
			assert.Equal(t, subscriptionStreamBufferSize, cap(s.deliver))
			assert.NotNil(t, s.messages())
			assert.NotNil(t, s.ended())
		})
	}
}

func TestIsSubscriptionStreamNotification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method string
		want   bool
	}{
		{"notifications/events/active", true},
		{"notifications/events/event", true},
		{"notifications/events/heartbeat", true},
		{"notifications/events/error", true},
		{"notifications/events/terminated", true},
		{"notifications/events/list_changed", false},
		{"notifications/progress", false},
		{"notifications/tools/list_changed", false},
		{"events/stream", false},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isSubscriptionStreamNotification(tt.method))
		})
	}
}

func TestSubscriptionStreamRegistry_RegisterLookupCleanup(t *testing.T) {
	t.Parallel()

	r := newSubscriptionStreamRegistry()
	s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: jsonrpc2.Int64ID(1), Method: methodEventsStream})
	other := newSubscriptionStreamFor(&jsonrpc2.Request{ID: jsonrpc2.Int64ID(2), Method: methodEventsStream})

	undo := r.registerHook(s)("ck-1")
	got, ok := r.lookup("ck-1")
	require.True(t, ok)
	assert.Same(t, s, got)

	_, ok = r.lookup("ck-unknown")
	assert.False(t, ok)

	undo()
	_, ok = r.lookup("ck-1")
	assert.False(t, ok, "cleanup must remove the route")

	// A cleanup only removes its own stream, never one registered under the
	// same key after it.
	undoOld := r.registerHook(s)("ck-2")
	undoNew := r.registerHook(other)("ck-2")
	undoOld()
	got, ok = r.lookup("ck-2")
	require.True(t, ok)
	assert.Same(t, other, got)
	undoNew()
	_, ok = r.lookup("ck-2")
	assert.False(t, ok)
}

func TestSubscriptionStreamRegistry_OfferOverflow(t *testing.T) {
	t.Parallel()

	r := newSubscriptionStreamRegistry()
	s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: jsonrpc2.Int64ID(1), Method: methodEventsStream})
	r.registerHook(s)("ck")
	msg := &jsonrpc2.Request{Method: "notifications/events/event"}

	for i := 0; i < subscriptionStreamBufferSize; i++ {
		require.False(t, r.offer("ck", s, msg, nil), "offer %d fits the buffer", i)
	}
	select {
	case <-s.ended():
		require.FailNow(t, "a full but not overflowed stream must not end")
	default:
	}

	assert.True(t, r.offer("ck", s, msg, nil), "the offer past the buffer overflows the stream")
	waitClosed(t, s.ended(), "the overflowed stream to end")
	_, ok := r.lookup("ck")
	assert.False(t, ok, "an overflowed stream must be removed from the registry")

	// A later offer on the removed stream neither reports a second overflow
	// nor closes ended again (which would panic).
	assert.False(t, r.offer("ck", s, msg, nil))
	assert.Len(t, s.deliver, subscriptionStreamBufferSize)
}

func TestSubscriptionStreamRegistry_OfferAfterCleanupDoesNotEndStream(t *testing.T) {
	t.Parallel()

	r := newSubscriptionStreamRegistry()
	s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: jsonrpc2.Int64ID(1), Method: methodEventsStream})
	undo := r.registerHook(s)("ck")
	msg := &jsonrpc2.Request{Method: "notifications/events/event"}
	for i := 0; i < subscriptionStreamBufferSize; i++ {
		require.False(t, r.offer("ck", s, msg, nil))
	}
	undo()

	assert.False(t, r.offer("ck", s, msg, nil), "a stream whose request ended cannot overflow")
	select {
	case <-s.ended():
		assert.Fail(t, "a stream whose request ended must not be marked overflowed")
	default:
	}
}

func TestSubscriptionStream_ClaimCancelRunsOnce(t *testing.T) {
	t.Parallel()

	s := newSubscriptionStreamFor(&jsonrpc2.Request{ID: jsonrpc2.Int64ID(1), Method: methodEventsStream})
	var runs atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.claimCancel(func() { runs.Add(1) })
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	waitClosed(t, done, "concurrent claimCancel calls")
	assert.Equal(t, int32(1), runs.Load(), "only the first claim may run")

	// A request that opened no stream has no once-guard: every claim runs.
	var nilStream *subscriptionStream
	var nilRuns int
	nilStream.claimCancel(func() { nilRuns++ })
	nilStream.claimCancel(func() { nilRuns++ })
	assert.Equal(t, 2, nilRuns)
}

func TestRouteSubscriptionNotification_DeliversWithClientID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		id     jsonrpc2.ID
		wantID any
	}{
		{name: "numeric id", id: jsonrpc2.Int64ID(4242), wantID: float64(4242)},
		{name: "string id", id: jsonrpc2.StringID("abc"), wantID: "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil)
			s := registerStream(t, p, "sess:token", tt.id)

			p.routeSubscriptionNotification(&jsonrpc2.Request{
				Method: "notifications/events/event",
				Params: json.RawMessage(`{"_meta":{"` + subscriptionIDMetaKey + `":"sess:token","other":"kept"},` +
					`"name":"clock-tick","cursor":"c-1"}`),
			})

			require.Len(t, s.deliver, 1)
			got := <-s.deliver
			req, ok := got.(*jsonrpc2.Request)
			require.True(t, ok)
			assert.Equal(t, "notifications/events/event", req.Method)
			assert.False(t, req.ID.IsValid(), "a delivered notification must stay a notification")
			params := decodedParams(t, got)
			assert.Equal(t, "clock-tick", params["name"])
			assert.Equal(t, "c-1", params["cursor"])
			meta, ok := params["_meta"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.wantID, meta[subscriptionIDMetaKey], "the client's own id must replace the composite key")
			assert.Equal(t, "kept", meta["other"])
		})
	}
}

// TestRouteSubscriptionNotification_KeepsLargeIntegersExact pins that only the
// subscriptionId is rewritten: event data reaches the client byte for byte,
// including integers a float64 cannot represent.
func TestRouteSubscriptionNotification_KeepsLargeIntegersExact(t *testing.T) {
	t.Parallel()
	p := NewHTTPProxy("localhost", 0, nil, nil)
	s := registerStream(t, p, "sess:token", jsonrpc2.Int64ID(7))

	p.routeSubscriptionNotification(&jsonrpc2.Request{
		Method: "notifications/events/event",
		Params: json.RawMessage(`{"_meta":{"` + subscriptionIDMetaKey + `":"sess:token"},` +
			`"name":"clock-tick","data":{"id":9007199254740993,"ts":1797416655585429123}}`),
	})

	require.Len(t, s.deliver, 1)
	req, ok := (<-s.deliver).(*jsonrpc2.Request)
	require.True(t, ok)
	assert.Contains(t, string(req.Params), `"id":9007199254740993`)
	assert.Contains(t, string(req.Params), `"ts":1797416655585429123`)
	assert.Contains(t, string(req.Params), `"`+subscriptionIDMetaKey+`":7`)
}

func TestRouteSubscriptionNotification_DropsUnmatched(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params string
	}{
		{name: "unknown subscriptionId", params: `{"_meta":{"` + subscriptionIDMetaKey + `":"sess:other"}}`},
		{name: "client id instead of composite key", params: `{"_meta":{"` + subscriptionIDMetaKey + `":7}}`},
		{name: "no subscriptionId", params: `{"_meta":{}}`},
		{name: "no _meta", params: `{"name":"clock-tick"}`},
		{name: "params not an object", params: `[1,2]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil)
			s := registerStream(t, p, "sess:token", jsonrpc2.Int64ID(7))

			p.routeSubscriptionNotification(&jsonrpc2.Request{
				Method: "notifications/events/event", Params: json.RawMessage(tt.params),
			})

			assert.Empty(t, s.deliver)
			assert.Empty(t, p.messageCh, "dropping a notification must not cancel anything upstream")
		})
	}
}

// TestRouteSubscriptionNotification_OverflowCancelsOnce drives the routing
// side alone: the notification past the buffer ends the stream and sends one
// notifications/cancelled for its composite key, later notifications are
// dropped, and the handler's own abandon claim then sends nothing more.
func TestRouteSubscriptionNotification_OverflowCancelsOnce(t *testing.T) {
	t.Parallel()

	p := NewHTTPProxy("localhost", 0, nil, nil)
	const ck = "sess:token"
	s := registerStream(t, p, ck, jsonrpc2.Int64ID(7))
	n := taggedNotification(t, "notifications/events/event", ck)

	for i := 0; i < subscriptionStreamBufferSize; i++ {
		p.routeSubscriptionNotification(n)
	}
	require.Empty(t, p.messageCh, "a full buffer alone must not cancel")

	p.routeSubscriptionNotification(n)
	waitClosed(t, s.ended(), "the overflowed stream to end")
	require.Len(t, p.messageCh, 1)
	c := requireCancelled(t, <-p.messageCh)
	assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonSlowClient}, c)

	// Later notifications find no route and are dropped without another cancel.
	p.routeSubscriptionNotification(n)
	assert.Empty(t, p.messageCh)

	// The handler noticing the end (or the client disconnecting) cannot cancel again.
	var handlerRan bool
	s.claimCancel(func() { handlerRan = true })
	assert.False(t, handlerRan)
}

// TestRouteResponseToWaiter_ResponseRetiresRoute pins that a routed response
// retires the stream's route: a notification after it is dropped, so it can
// neither overflow the stream nor cancel a request that got its response.
func TestRouteResponseToWaiter_ResponseRetiresRoute(t *testing.T) {
	t.Parallel()

	p := NewHTTPProxy("localhost", 0, nil, nil)
	waitCh, ck, cleanup, err := p.createWaiter("sess", jsonrpc2.Int64ID(7))
	require.NoError(t, err)
	t.Cleanup(cleanup)
	s := registerStream(t, p, ck, jsonrpc2.Int64ID(7))

	resp, err := jsonrpc2.NewResponse(jsonrpc2.StringID(ck), map[string]any{}, nil)
	require.NoError(t, err)
	p.routeResponseToWaiter(resp)
	require.Len(t, waitCh, 1)
	_, ok := p.subStreams.lookup(ck)
	assert.False(t, ok, "the response must retire the route")

	n := taggedNotification(t, "notifications/events/event", ck)
	for i := 0; i <= subscriptionStreamBufferSize; i++ {
		p.routeSubscriptionNotification(n)
	}
	select {
	case <-s.ended():
		t.Fatal("a notification after the response must not overflow the stream")
	default:
	}
	assert.Empty(t, s.deliver, "a notification after the response must be dropped")
	assert.Empty(t, p.messageCh, "a request that got its response must never be cancelled")
}

func TestSendCorrelatedRequest_BeforeSend(t *testing.T) {
	t.Parallel()

	t.Run("hook runs before the request is sent and its undo runs on cleanup", func(t *testing.T) {
		t.Parallel()
		p := NewHTTPProxy("localhost", 0, nil, nil)
		var hookCK string
		var queuedAtHook int
		var undos int
		req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream}

		_, _, ck, cleanup, err := p.sendCorrelatedRequest("sess", req, func(ck string) func() {
			hookCK = ck
			queuedAtHook = len(p.messageCh)
			return func() { undos++ }
		})
		require.NoError(t, err)

		assert.Equal(t, ck, hookCK, "the hook must see the composite key the request is sent with")
		assert.Zero(t, queuedAtHook, "the hook must run before the request reaches the backend")
		sent, ok := recvUpstream(t, p).(*jsonrpc2.Request)
		require.True(t, ok)
		assert.Equal(t, ck, sent.ID.Raw())
		assert.Zero(t, undos)

		cleanup()
		assert.Equal(t, 1, undos)
	})

	t.Run("undo runs when the send fails", func(t *testing.T) {
		t.Parallel()
		p := NewHTTPProxy("localhost", 0, nil, nil)
		for i := 0; i < cap(p.messageCh); i++ {
			p.messageCh <- &jsonrpc2.Request{Method: "filler"}
		}
		var undos int
		req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream}

		_, _, _, _, err := p.sendCorrelatedRequest("sess", req, func(string) func() {
			return func() { undos++ }
		})
		require.Error(t, err)
		assert.Equal(t, 1, undos)
	})
}

func TestAbandonRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		responseQueue bool
		wantCancel    bool
	}{
		{name: "no response yet sends cancel", wantCancel: true},
		{name: "response already queued sends nothing", responseQueue: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil)
			waitCh := make(chan jsonrpc2.Message, 1)
			if tt.responseQueue {
				waitCh <- &jsonrpc2.Response{ID: jsonrpc2.StringID("sess:token")}
			}

			p.abandonRequest("tools/call", "sess:token", waitCh, cancelReasonTimeout)

			if !tt.wantCancel {
				assert.Empty(t, p.messageCh)
				return
			}
			require.Len(t, p.messageCh, 1)
			assert.Equal(t, cancelledNotification{RequestID: "sess:token", Reason: cancelReasonTimeout},
				requireCancelled(t, <-p.messageCh))
		})
	}
}

// TestAbandonRequest_CancelDecision pins which method and reason pairs send
// notifications/cancelled when no response is queued: a client that went away
// (closed the request, or could not be written to) cancels only a
// subscription stream, which has no other way to end, while the proxy's own
// reasons cancel every request. initialize is never cancelled.
func TestAbandonRequest_CancelDecision(t *testing.T) {
	t.Parallel()

	const initialize = "initialize"
	tests := []struct {
		method     string
		reason     string
		wantCancel bool
	}{
		{methodEventsStream, cancelReasonClientClosed, true},
		{methodEventsStream, cancelReasonWriteFailed, true},
		{methodEventsStream, cancelReasonTimeout, true},
		{methodEventsStream, cancelReasonSlowClient, true},
		{methodEventsStream, cancelReasonShutdown, true},

		{"tools/call", cancelReasonClientClosed, false},
		{"tools/call", cancelReasonWriteFailed, false},
		{"tools/call", cancelReasonTimeout, true},
		{"tools/call", cancelReasonSlowClient, true},
		{"tools/call", cancelReasonShutdown, true},

		{"events/poll", cancelReasonClientClosed, false},
		{"events/poll", cancelReasonWriteFailed, false},
		{"events/poll", cancelReasonTimeout, true},

		{initialize, cancelReasonClientClosed, false},
		{initialize, cancelReasonWriteFailed, false},
		{initialize, cancelReasonTimeout, false},
		{initialize, cancelReasonSlowClient, false},
		{initialize, cancelReasonShutdown, false},
	}
	for _, tt := range tests {
		t.Run(tt.method+"/"+tt.reason, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil)

			p.abandonRequest(tt.method, "sess:token", make(chan jsonrpc2.Message, 1), tt.reason)

			if !tt.wantCancel {
				assert.Empty(t, p.messageCh)
				return
			}
			require.Len(t, p.messageCh, 1)
			assert.Equal(t, cancelledNotification{RequestID: "sess:token", Reason: tt.reason},
				requireCancelled(t, <-p.messageCh))
		})
	}

	// A queued response wins even for a subscription stream the client left.
	t.Run("events/stream with a queued response", func(t *testing.T) {
		t.Parallel()
		p := NewHTTPProxy("localhost", 0, nil, nil)
		waitCh := make(chan jsonrpc2.Message, 1)
		waitCh <- &jsonrpc2.Response{ID: jsonrpc2.StringID("sess:token")}

		p.abandonRequest(methodEventsStream, "sess:token", waitCh, cancelReasonClientClosed)

		assert.Empty(t, p.messageCh)
	})
}

// sseTestWriter is an http.ResponseWriter and http.Flusher for driving
// handleSingleRequestSSE directly. Its first Write signals blocked and then
// waits for release, standing in for a client that stopped reading. With
// failAfterRelease set, every write after release fails, as when the client
// has gone away.
type sseTestWriter struct {
	header           http.Header
	blocked          chan struct{}
	blockOnce        sync.Once
	release          chan struct{}
	failAfterRelease bool

	mu      sync.Mutex
	buf     bytes.Buffer
	aborted bool // the handler panicked with http.ErrAbortHandler
}

func newSSETestWriter() *sseTestWriter {
	return &sseTestWriter{header: http.Header{}, blocked: make(chan struct{}), release: make(chan struct{})}
}

// newFailingSSEWriter returns an sseTestWriter whose every Write fails at once.
func newFailingSSEWriter() *sseTestWriter {
	w := newSSETestWriter()
	w.failAfterRelease = true
	close(w.release)
	return w
}

func (w *sseTestWriter) Header() http.Header { return w.header }

func (*sseTestWriter) WriteHeader(int) {}

func (*sseTestWriter) Flush() {}

func (w *sseTestWriter) Write(b []byte) (int, error) {
	w.blockOnce.Do(func() { close(w.blocked) })
	<-w.release
	if w.failAfterRelease {
		return 0, errors.New("client went away")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(b)
}

// frames returns the SSE data payloads written so far, decoded.
func (w *sseTestWriter) frames(t *testing.T) []map[string]any {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []map[string]any
	sc := bufio.NewScanner(bytes.NewReader(w.buf.Bytes()))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			var frame map[string]any
			require.NoError(t, json.Unmarshal([]byte(data), &frame))
			out = append(out, frame)
		}
	}
	require.NoError(t, sc.Err())
	return out
}

// serveSSE runs handleSingleRequestSSE for req on a goroutine and returns a
// channel closed when it returns, along with the request as the backend
// received it.
func serveSSE(
	ctx context.Context, t *testing.T, p *HTTPProxy, w *sseTestWriter, req *jsonrpc2.Request,
) (<-chan struct{}, *jsonrpc2.Request) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if rec := recover(); rec != nil {
				if rec != http.ErrAbortHandler { //nolint:errorlint // net/http compares the sentinel the same way
					panic(rec)
				}
				w.mu.Lock()
				w.aborted = true
				w.mu.Unlock()
			}
		}()
		p.handleSingleRequestSSE(ctx, w, "sess", req, false)
	}()
	sent, ok := recvUpstream(t, p).(*jsonrpc2.Request)
	require.True(t, ok)
	require.Equal(t, req.Method, sent.Method)
	return done, sent
}

// TestHandleSingleRequestSSE_FailedWrite pins that a failed write to the
// client cancels an events/stream upstream, once, with the composite key, but
// not a tools/call whose interim progress could not be written: a client that
// went away has not cancelled the request (MCP Streamable HTTP). The handler
// sends any cancel before it returns, so p.messageCh is settled once it has.
func TestHandleSingleRequestSSE_FailedWrite(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		req        *jsonrpc2.Request
		notify     func(t *testing.T, sent *jsonrpc2.Request) jsonrpc2.Message
		wantCancel bool
	}{
		{
			name:       "events/stream notification cancels",
			wantCancel: true,
			req:        &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream, Params: json.RawMessage(`{}`)},
			notify: func(t *testing.T, sent *jsonrpc2.Request) jsonrpc2.Message {
				t.Helper()
				return taggedNotification(t, "notifications/events/active", sent.ID.Raw())
			},
		},
		{
			name: "tools/call progress does not cancel",
			req: &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: "tools/call",
				Params: json.RawMessage(`{"_meta":{"progressToken":"p-1"}}`)},
			notify: func(t *testing.T, sent *jsonrpc2.Request) jsonrpc2.Message {
				t.Helper()
				token, ok := extractMetaProgressToken(sent.Params)
				require.True(t, ok)
				n, err := jsonrpc2.NewNotification(methodProgress, map[string]any{"progressToken": token, "progress": 1})
				require.NoError(t, err)
				return n
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newDispatcherTestProxy(t)
			w := newFailingSSEWriter()

			done, sent := serveSSE(t.Context(), t, p, w, tt.req)
			sendFromBackend(t, p, tt.notify(t, sent))
			waitClosed(t, done, "the handler to return after the failed write")

			if !tt.wantCancel {
				assert.Empty(t, p.messageCh, "a failed write must not cancel a request other than a subscription stream")
				return
			}
			require.Len(t, p.messageCh, 1, "exactly one cancel")
			c := requireCancelled(t, <-p.messageCh)
			assert.Equal(t, cancelledNotification{RequestID: sent.ID.Raw().(string), Reason: cancelReasonWriteFailed}, c)
		})
	}
}

// TestHandleSingleRequestSSE_BackPressure drives a real handler and dispatcher
// with a client that stops reading: the handler blocks writing the first
// notification, so the next subscriptionStreamBufferSize fill the buffer and
// the one after overflows the stream. The routing side's cancel (if any) is
// received before the blocked write is released; the stream's once-guard then
// leaves nothing for the handler to send, and the handler sends upstream
// synchronously, so once it has returned p.messageCh must be empty.
func TestHandleSingleRequestSSE_BackPressure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// respondFirst routes the response before the overflow.
		respondFirst bool
		// afterOverflow runs once the stream has overflowed, before the
		// blocked write is released.
		afterOverflow    func(cancelClient context.CancelFunc)
		failAfterRelease bool
	}{
		{
			name: "overflow ends the stream with one cancel",
		},
		{
			name:          "overflow then client disconnect sends one cancel",
			afterOverflow: func(cancelClient context.CancelFunc) { cancelClient() },
		},
		{
			name:             "overflow then failed write sends one cancel",
			failAfterRelease: true,
		},
		{
			name:         "response then notifications: no overflow, no cancel",
			respondFirst: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newDispatcherTestProxy(t)
			w := newSSETestWriter()
			w.failAfterRelease = tt.failAfterRelease
			ctx, cancelClient := context.WithCancel(t.Context())
			t.Cleanup(cancelClient)

			req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream, Params: json.RawMessage(`{}`)}
			done, sent := serveSSE(ctx, t, p, w, req)
			ck := sent.ID.Raw().(string)
			s, ok := p.subStreams.lookup(ck)
			require.True(t, ok, "the route must exist while the request is in flight")

			n := taggedNotification(t, "notifications/events/event", ck)
			sendFromBackend(t, p, n)
			waitClosed(t, w.blocked, "the handler to block writing to the client")
			if tt.respondFirst {
				resp, err := jsonrpc2.NewResponse(sent.ID, map[string]any{}, nil)
				require.NoError(t, err)
				sendFromBackend(t, p, resp)
			}
			for i := 0; i <= subscriptionStreamBufferSize; i++ {
				sendFromBackend(t, p, n)
			}
			if tt.respondFirst {
				// The response retired the route: the later notifications are
				// dropped, nothing overflows or cancels, and the client gets
				// the notification it was sent before the result.
				syncDispatcher(t, p)
				select {
				case <-s.ended():
					t.Fatal("a notification after the response must not overflow the stream")
				default:
				}
				close(w.release)
				waitClosed(t, done, "the handler to end the stream")
				assert.Empty(t, p.messageCh, "a request that got its response must never be cancelled")
				frames := w.frames(t)
				require.Len(t, frames, 2)
				assert.Contains(t, frames[1], "result")
				return
			}
			waitClosed(t, s.ended(), "the stream to overflow")
			// The routing side claims the cancel before closing ended; wait
			// for the dispatcher anyway, so a wrong cancel cannot arrive late.
			syncDispatcher(t, p)
			_, ok = p.subStreams.lookup(ck)
			assert.False(t, ok, "an overflowed stream must stop receiving notifications")
			if !tt.respondFirst {
				assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonSlowClient},
					requireCancelled(t, recvUpstream(t, p)), "the routing side must cancel while the handler is blocked")
			}
			require.Empty(t, p.messageCh, "an overflow must send at most one cancel")

			if tt.afterOverflow != nil {
				tt.afterOverflow(cancelClient)
			}
			close(w.release)
			waitClosed(t, done, "the handler to end the stream")
			assert.Empty(t, p.messageCh, "the handler must not send a second cancel")

			if !tt.respondFirst {
				for _, frame := range w.frames(t) {
					assert.NotContains(t, frame, "result", "an overflowed stream must end without a response")
				}
			}
		})
	}
}

// TestRestoreResultSubscriptionID pins that only a result tag equal to the
// composite key is restored, and every other result passes byte for byte.
func TestRestoreResultSubscriptionID(t *testing.T) {
	t.Parallel()

	const ck = "sess:token"
	tagged := func(tag string) string {
		return `{"resultType":"complete","_meta":{"` + subscriptionIDMetaKey + `":` + tag + `,"other":"kept"}}`
	}

	tests := []struct {
		name string
		ck   string
		id   jsonrpc2.ID
		in   string
		want string
	}{
		{name: "composite key replaced with numeric id", ck: ck, id: jsonrpc2.Int64ID(7), in: tagged(`"` + ck + `"`), want: tagged(`7`)},
		{name: "composite key replaced with string id", ck: ck, id: jsonrpc2.StringID("abc"), in: tagged(`"` + ck + `"`), want: tagged(`"abc"`)},
		{name: "id above 2^53 kept exact", ck: ck, id: jsonrpc2.Int64ID(9007199254740993), in: tagged(`"` + ck + `"`), want: tagged(`9007199254740993`)},
		{name: "other key untouched", ck: ck, id: jsonrpc2.Int64ID(7), in: tagged(`"sess:other"`), want: tagged(`"sess:other"`)},
		{name: "numeric tag untouched", ck: ck, id: jsonrpc2.Int64ID(7), in: tagged(`7`), want: tagged(`7`)},
		{name: "empty tag untouched even for an empty key", ck: "", id: jsonrpc2.Int64ID(7), in: tagged(`""`), want: tagged(`""`)},
		{name: "_meta not an object", ck: ck, id: jsonrpc2.Int64ID(7), in: `{"_meta":"` + ck + `"}`, want: `{"_meta":"` + ck + `"}`},
		{name: "result without _meta", ck: ck, id: jsonrpc2.Int64ID(7), in: `{"ok":true}`, want: `{"ok":true}`},
		{name: "result not an object", ck: ck, id: jsonrpc2.Int64ID(7), in: `["` + ck + `"]`, want: `["` + ck + `"]`},
		{name: "null result", ck: ck, id: jsonrpc2.Int64ID(7), in: `null`, want: `null`},
		{name: "no result", ck: ck, id: jsonrpc2.Int64ID(7), in: ``, want: ``},
		{name: "untagged big numbers kept exact", ck: ck, id: jsonrpc2.Int64ID(7), in: `{"n":9007199254740993}`, want: `{"n":9007199254740993}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got json.RawMessage
			require.NotPanics(t, func() { got = restoreResultSubscriptionID(json.RawMessage(tt.in), tt.ck, tt.id) })
			if tt.in == tt.want {
				assert.Equal(t, tt.in, string(got), "an untouched result must pass byte for byte")
				return
			}
			assert.JSONEq(t, tt.want, string(got))
			// JSONEq decodes numbers as float64, so check the tag on the raw wire too.
			tag := tt.want[strings.Index(tt.want, subscriptionIDMetaKey)-1 : strings.Index(tt.want, `,"other"`)]
			assert.Contains(t, string(got), tag)
		})
	}
}

// TestRestoreResponseID_RestoresResultSubscriptionID pins that restoring a
// response's id also restores the client's id in its result's subscriptionId
// tag when that tag is the composite key, and leaves every other response
// shape intact apart from the id.
func TestRestoreResponseID_RestoresResultSubscriptionID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   jsonrpc2.ID
		// result is the backend's raw JSON result, with %CK% standing for
		// the composite key; empty means an error response.
		result string
		// wantResult is the result the client gets, as JSON.
		wantResult string
	}{
		{
			name:       "numeric id",
			id:         jsonrpc2.Int64ID(7),
			result:     `{"resultType":"complete","_meta":{"` + subscriptionIDMetaKey + `":"%CK%"}}`,
			wantResult: `{"resultType":"complete","_meta":{"` + subscriptionIDMetaKey + `":7}}`,
		},
		{
			name:       "string id",
			id:         jsonrpc2.StringID("abc"),
			result:     `{"resultType":"complete","_meta":{"` + subscriptionIDMetaKey + `":"%CK%"}}`,
			wantResult: `{"resultType":"complete","_meta":{"` + subscriptionIDMetaKey + `":"abc"}}`,
		},
		{
			name:       "other key untouched",
			id:         jsonrpc2.Int64ID(7),
			result:     `{"_meta":{"` + subscriptionIDMetaKey + `":"sess:other"}}`,
			wantResult: `{"_meta":{"` + subscriptionIDMetaKey + `":"sess:other"}}`,
		},
		{
			name:       "result without _meta",
			id:         jsonrpc2.Int64ID(7),
			result:     `{"ok":true}`,
			wantResult: `{"ok":true}`,
		},
		{
			name:       "result not an object",
			id:         jsonrpc2.Int64ID(7),
			result:     `"%CK%"`,
			wantResult: `"%CK%"`,
		},
		{
			name: "error response",
			id:   jsonrpc2.Int64ID(7),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil)
			_, ck, cleanup, err := p.createWaiter("sess", tt.id)
			require.NoError(t, err)
			t.Cleanup(cleanup)

			resp := &jsonrpc2.Response{ID: jsonrpc2.StringID(ck)}
			if tt.result == "" {
				resp.Error = errors.New("boom")
			} else {
				resp.Result = json.RawMessage(strings.ReplaceAll(tt.result, "%CK%", ck))
			}

			var got jsonrpc2.Message
			require.NotPanics(t, func() { got = p.restoreResponseID(resp, ck) })
			restored, ok := got.(*jsonrpc2.Response)
			require.True(t, ok, "expected a *jsonrpc2.Response, got %T", got)
			assert.Equal(t, tt.id, restored.ID)
			if tt.result == "" {
				require.Error(t, restored.Error)
				assert.Contains(t, restored.Error.Error(), "boom")
				return
			}
			require.NoError(t, restored.Error)
			assert.JSONEq(t, strings.ReplaceAll(tt.wantResult, "%CK%", ck), string(restored.Result))
		})
	}
}

// TestHandleSingleRequestSSE_OverflowDrainsQueueFirst drives a real handler
// and dispatcher with a client that stops reading: the handler blocks writing
// the first notification, the next subscriptionStreamBufferSize fill the
// buffer, and the one after overflows the stream (it and later ones are
// dropped). Once the client reads again, it must get every notification
// accepted before the overflow, in order, and then the overflow error event.
// The handler's select sees both a full buffer and the ended stream ready, so
// without the drain it would skip queued notifications.
func TestHandleSingleRequestSSE_OverflowDrainsQueueFirst(t *testing.T) {
	t.Parallel()

	p := newDispatcherTestProxy(t)
	w := newSSETestWriter()
	req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream, Params: json.RawMessage(`{}`)}
	done, sent := serveSSE(t.Context(), t, p, w, req)
	ck := sent.ID.Raw().(string)
	s, ok := p.subStreams.lookup(ck)
	require.True(t, ok, "the route must exist while the request is in flight")

	event := func(i int) jsonrpc2.Message {
		return &jsonrpc2.Request{
			Method: "notifications/events/event",
			Params: subscriptionTag(t, ck, map[string]any{"cursor": fmt.Sprintf("c-%d", i)}),
		}
	}
	// The handler takes event 0 off the buffer and blocks writing it.
	sendFromBackend(t, p, event(0))
	waitClosed(t, w.blocked, "the handler to block writing to the client")
	// Events 1..buffer size fill the buffer; the next overflows the stream,
	// and the one after finds no route.
	accepted := subscriptionStreamBufferSize + 1
	for i := 1; i <= accepted+1; i++ {
		sendFromBackend(t, p, event(i))
	}
	waitClosed(t, s.ended(), "the stream to overflow")
	syncDispatcher(t, p)
	require.Len(t, s.deliver, subscriptionStreamBufferSize, "the buffer must still hold every accepted notification")
	assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonSlowClient},
		requireCancelled(t, recvUpstream(t, p)))

	close(w.release)
	waitClosed(t, done, "the handler to end the stream")
	assert.Empty(t, p.messageCh, "the handler must not send a second cancel")

	frames := w.frames(t)
	require.Len(t, frames, accepted+1, "every accepted notification and the error event")
	for i, frame := range frames[:accepted] {
		require.Equal(t, "notifications/events/event", frame["method"], "frame %d: %v", i, frame)
		params, ok := frame["params"].(map[string]any)
		require.True(t, ok, "frame %d: %v", i, frame)
		require.Equal(t, fmt.Sprintf("c-%d", i), params["cursor"], "notifications must arrive in order")
		meta, ok := params["_meta"].(map[string]any)
		require.True(t, ok, "frame %d: %v", i, frame)
		require.Equal(t, float64(7), meta[subscriptionIDMetaKey])
	}
	last := frames[accepted]
	assert.Equal(t, float64(7), last["id"])
	assert.NotContains(t, last, "result")
	errObj, ok := last["error"].(map[string]any)
	require.True(t, ok, "the stream must end with an error event, got %v", last)
	assert.Equal(t, float64(-32000), errObj["code"])
	assert.Equal(t, errSubscriptionStreamOverflow.Error(), errObj["message"])
}

// TestHandleSingleRequestSSE_OverflowWinsOverFinalResponse pins that when the
// backend answers right after the stream overflowed (as it does once it is
// cancelled), the client still gets the overflow error, not the final result
// that would hide the dropped notifications. The handler sees the overflowed
// stream and the response ready at once, and select picks at random, so the
// case runs many times.
func TestHandleSingleRequestSSE_OverflowWinsOverFinalResponse(t *testing.T) {
	t.Parallel()

	for i := range 40 {
		t.Run(fmt.Sprintf("run %d", i), func(t *testing.T) {
			t.Parallel()
			p := newDispatcherTestProxy(t)
			w := newSSETestWriter()
			req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream, Params: json.RawMessage(`{}`)}
			done, sent := serveSSE(t.Context(), t, p, w, req)
			ck := sent.ID.Raw().(string)
			s, ok := p.subStreams.lookup(ck)
			require.True(t, ok)

			event := &jsonrpc2.Request{Method: "notifications/events/event", Params: subscriptionTag(t, ck, nil)}
			sendFromBackend(t, p, event)
			waitClosed(t, w.blocked, "the handler to block writing to the client")
			for range subscriptionStreamBufferSize + 1 {
				sendFromBackend(t, p, event)
			}
			waitClosed(t, s.ended(), "the stream to overflow")
			final, err := jsonrpc2.NewResponse(jsonrpc2.StringID(ck), map[string]any{"done": true}, nil)
			require.NoError(t, err)
			sendFromBackend(t, p, final)
			syncDispatcher(t, p)

			close(w.release)
			waitClosed(t, done, "the handler to end the stream")
			frames := w.frames(t)
			last := frames[len(frames)-1]
			assert.NotContains(t, last, "result", "the final result must not hide the overflow")
			errObj, ok := last["error"].(map[string]any)
			require.True(t, ok, "the stream must end with the overflow error, got %v", last)
			assert.Equal(t, errSubscriptionStreamOverflow.Error(), errObj["message"])
		})
	}
}

// TestHandleSingleRequestSSE_ClientLeftWritesNoErrorFrame pins that a request
// whose client disconnected before any frame gets no synthetic -32000 Timeout
// event (an audit middleware would record it as the stream's first frame, a
// backend error) and aborts with http.ErrAbortHandler instead, so it is not a
// success either, while a request that timed out still gets the event.
func TestHandleSingleRequestSSE_ClientLeftWritesNoErrorFrame(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		end         func(cancel context.CancelFunc)
		wantFrames  int
		wantAborted bool
	}{
		{name: "client disconnect", end: func(cancel context.CancelFunc) { cancel() }, wantAborted: true},
		{name: "deadline exceeded", end: nil, wantFrames: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newDispatcherTestProxy(t)
			p.requestTimeout = 100 * time.Millisecond
			w := newSSETestWriter()
			close(w.release)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: "tools/call", Params: json.RawMessage(`{}`)}
			done, _ := serveSSE(ctx, t, p, w, req)
			if tt.end != nil {
				tt.end(cancel)
			}
			waitClosed(t, done, "the handler to return")
			assert.Len(t, w.frames(t), tt.wantFrames)
			w.mu.Lock()
			defer w.mu.Unlock()
			assert.Equal(t, tt.wantAborted, w.aborted)
		})
	}
}

// TestForwardResponseToClients_DroppedMessageEndsStream pins that a stream
// whose final response or tagged event is dropped on a full response channel
// ends as on overflow, instead of waiting with no timeout or letting the
// client's cursor skip the event. Only the event's stream is cancelled
// upstream: for a final response the backend already answered.
func TestForwardResponseToClients_DroppedMessageEndsStream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// msg builds the message dropped on the full channel, for the stream under ck.
		msg       func(t *testing.T, ck string) jsonrpc2.Message
		wantEnded bool
		// wantCancel is the reason of the one notifications/cancelled sent, if any.
		wantCancel string
	}{
		{
			name: "final response: no cancel, the backend answered",
			msg: func(t *testing.T, ck string) jsonrpc2.Message {
				t.Helper()
				resp, err := jsonrpc2.NewResponse(jsonrpc2.StringID(ck), map[string]any{}, nil)
				require.NoError(t, err)
				return resp
			},
			wantEnded: true,
		},
		{
			name: "tagged event notification: one cancel, the cursor would skip it",
			msg: func(t *testing.T, ck string) jsonrpc2.Message {
				t.Helper()
				return taggedNotification(t, "notifications/events/active", ck)
			},
			wantEnded:  true,
			wantCancel: cancelReasonDropped,
		},
		{
			name: "event notification for another stream",
			msg: func(t *testing.T, _ string) jsonrpc2.Message {
				t.Helper()
				return taggedNotification(t, "notifications/events/active", "sess:other")
			},
		},
		{
			name: "list_changed is not a stream's",
			msg: func(t *testing.T, ck string) jsonrpc2.Message {
				t.Helper()
				return taggedNotification(t, methodEventsListChanged, ck)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := NewHTTPProxy("localhost", 0, nil, nil) // no dispatcher: responseCh stays full
			t.Cleanup(func() { _ = p.Stop(context.Background()) })
			w := newSSETestWriter()
			close(w.release)

			req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodEventsStream, Params: json.RawMessage(`{}`)}
			done, sent := serveSSE(t.Context(), t, p, w, req)
			for len(p.responseCh) < cap(p.responseCh) {
				p.responseCh <- &jsonrpc2.Request{Method: "notifications/message"}
			}
			ck := sent.ID.Raw().(string)

			require.Error(t, p.ForwardResponseToClients(t.Context(), tt.msg(t, ck)))
			_, routed := p.subStreams.lookup(ck)
			if !tt.wantEnded {
				assert.True(t, routed, "the stream goes on")
				assert.Empty(t, p.messageCh, "no cancel")
				return
			}
			waitClosed(t, done, "the stream to end")
			frames := w.frames(t)
			require.Len(t, frames, 1)
			errObj, ok := frames[0]["error"].(map[string]any)
			require.True(t, ok, "frame: %v", frames[0])
			assert.Equal(t, errSubscriptionStreamOverflow.Error(), errObj["message"])
			assert.False(t, routed, "the route is retired")
			if tt.wantCancel == "" {
				assert.Empty(t, p.messageCh, "no cancel")
				return
			}
			require.Len(t, p.messageCh, 1, "one cancel")
			cancelled, ok := (<-p.messageCh).(*jsonrpc2.Request)
			require.True(t, ok)
			assert.Equal(t, methodCancelled, cancelled.Method)
			assert.JSONEq(t, `{"requestId":"`+ck+`","reason":"`+tt.wantCancel+`"}`, string(cancelled.Params))
		})
	}
}
