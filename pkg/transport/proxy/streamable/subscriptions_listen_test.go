// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// TestSubscriptionsListen_NotificationsAreRoutedByStreamKind opens a listen
// stream and an events/stream with the same client id next to a Legacy GET
// stream. The listen stream takes every notification tagged with its key, the
// events/stream only its own events, and a tagged notification that no stream
// takes is dropped, although the Legacy session would get the same notification
// without a tag. Progress keeps its token route.
func TestSubscriptionsListen_NotificationsAreRoutedByStreamKind(t *testing.T) {
	t.Parallel()
	b := startEventsBackend(t, 0)
	const uri = "file:///watched"
	legacy := b.proxy.serverStreams.register("legacy-session")
	b.proxy.routing.addSubscription(uri, "legacy-session")
	progress := make(chan jsonrpc2.Message, 1)
	b.proxy.routing.recordProgressToken("token", progressRoute{deliver: progress, originalToken: "client-token"})

	listen := b.openSSE(t.Context(), t, modernBody(1, methodSubscriptionsListen))
	listenReq, listenKey := b.nextRequest(t)
	events := b.openSSE(t.Context(), t, rpcBody(`1`, methodEventsStream, `{"name":"clock-tick"}`))
	eventsReq, eventsKey := b.nextRequest(t)

	b.notify(t, methodToolsListChanged, eventsKey, nil)
	b.notify(t, methodResourcesUpdated, eventsKey, map[string]any{"uri": uri})
	b.notify(t, methodToolsListChanged, "unknown-session:unknown-token", nil)
	b.notify(t, methodToolsListChanged, 1, nil) // the client's id, not the key
	b.notify(t, methodProgress, listenKey, map[string]any{"progressToken": "token"})

	listenMethods := []string{"notifications/subscriptions/acknowledged", methodToolsListChanged,
		methodResourcesUpdated, methodEventsListChanged}
	for _, method := range listenMethods {
		b.notify(t, method, listenKey, map[string]any{"uri": uri})
	}
	b.notify(t, "notifications/events/event", eventsKey, nil)
	b.send(t, &jsonrpc2.Request{Method: methodToolsListChanged, Params: json.RawMessage(`{"untagged":true}`)})
	b.respond(t, listenReq)
	b.respond(t, eventsReq)

	for _, method := range listenMethods {
		frame := nextFrame(t, listen)
		requireNotification(t, frame, method)
		assert.Equal(t, float64(1), subscriptionIDOf(t, frame))
	}
	requireFinalResponse(t, nextFrame(t, listen), float64(1))
	requireStreamEnded(t, listen)

	requireNotification(t, nextFrame(t, events), "notifications/events/event")
	requireFinalResponse(t, nextFrame(t, events), float64(1))
	requireStreamEnded(t, events)

	// The dispatcher works in order, so everything before the responses is routed.
	assert.Len(t, progress, 1, "tagged progress goes to its token's route")
	require.Len(t, legacy.data, 1, "only the untagged list_changed reaches the session")
	broadcast, ok := (<-legacy.data).(*jsonrpc2.Request)
	require.True(t, ok)
	assert.JSONEq(t, `{"untagged":true}`, string(broadcast.Params))
}

// TestHandleSingleRequestSSE_ListenKeepAlive pins that an idle listen stream
// gets keep-alive comments, which an events/stream does not, and that a failed
// one, like a disconnect, cancels the stream upstream exactly once: on stdio the
// backend keeps the subscription until it is told. Without them nothing would be
// written to a vanished client, so its stream would stay open.
func TestHandleSingleRequestSSE_ListenKeepAlive(t *testing.T) {
	t.Parallel()

	const keepAlive = ": keep-alive\n\n"
	newProxy := func(t *testing.T) *HTTPProxy {
		t.Helper()
		p := newDispatcherTestProxy(t)
		p.sessionTTL = 20 * time.Millisecond // a keep-alive every 10 ms
		return p
	}
	request := func(method string) *jsonrpc2.Request {
		return &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: method, Params: json.RawMessage(`{}`)}
	}
	written := func(w *sseTestWriter) string {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.buf.String()
	}
	requireOneCancel := func(t *testing.T, p *HTTPProxy, sent *jsonrpc2.Request, reason string) {
		t.Helper()
		require.Len(t, p.messageCh, 1, "exactly one cancel")
		assert.Equal(t, cancelledNotification{RequestID: sent.ID.Raw().(string), Reason: reason},
			requireCancelled(t, <-p.messageCh))
	}

	t.Run("a failed keep-alive ends and cancels the stream", func(t *testing.T) {
		t.Parallel()
		p := newProxy(t)
		done, sent := serveSSE(t.Context(), t, p, newFailingSSEWriter(), request(methodSubscriptionsListen))
		waitClosed(t, done, "the handler to return after the failed keep-alive")
		requireOneCancel(t, p, sent, cancelReasonWriteFailed)
		_, routed := p.subStreams.lookup(sent.ID.Raw().(string))
		assert.False(t, routed, "the route is removed")
		assert.Zero(t, syncMapLen(&p.waiters))
		assert.Zero(t, p.cancels.size(), "the cancellation index entry is removed")
	})

	t.Run("only a listen stream gets keep-alive comments", func(t *testing.T) {
		t.Parallel()
		p := newProxy(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		eventsWriter, listenWriter := newSSETestWriter(), newSSETestWriter()
		close(eventsWriter.release)
		close(listenWriter.release)

		eventsDone, _ := serveSSE(t.Context(), t, p, eventsWriter, request(methodEventsStream))
		listenDone, sent := serveSSE(ctx, t, p, listenWriter, request(methodSubscriptionsListen))
		require.Eventually(t, func() bool { return strings.Count(written(listenWriter), keepAlive) >= 3 },
			5*time.Second, 5*time.Millisecond, "an idle listen stream must get keep-alive comments")
		assert.Empty(t, written(eventsWriter), "an events/stream has heartbeats of its own")

		cancel()
		waitClosed(t, listenDone, "the handler to return after the client left")
		requireOneCancel(t, p, sent, cancelReasonClientClosed)
		select {
		case <-eventsDone:
			require.Fail(t, "the other stream must stay open")
		default:
		}
	})
}

// TestForwardResponseToClients_DroppedNotificationEndsListenStream pins that a
// listen stream ends when a notification tagged for it is dropped on a full
// response channel, instead of silently missing it. One it would not have got
// leaves it open.
func TestForwardResponseToClients_DroppedNotificationEndsListenStream(t *testing.T) {
	t.Parallel()
	p := NewHTTPProxy("localhost", 0, nil, nil) // no dispatcher: responseCh stays full
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	w := newSSETestWriter()
	close(w.release)

	req := &jsonrpc2.Request{ID: jsonrpc2.Int64ID(7), Method: methodSubscriptionsListen, Params: json.RawMessage(`{}`)}
	done, sent := serveSSE(t.Context(), t, p, w, req)
	ck := sent.ID.Raw().(string)
	for len(p.responseCh) < cap(p.responseCh) {
		p.responseCh <- &jsonrpc2.Request{Method: methodLoggingMessage}
	}

	for _, other := range []*jsonrpc2.Request{{Method: methodToolsListChanged}, taggedNotification(t, methodProgress, ck)} {
		require.Error(t, p.ForwardResponseToClients(t.Context(), other))
		_, routed := p.subStreams.lookup(ck)
		require.True(t, routed, "%s is not the stream's", other.Method)
		require.Empty(t, p.messageCh)
	}

	require.Error(t, p.ForwardResponseToClients(t.Context(), taggedNotification(t, methodToolsListChanged, ck)))
	waitClosed(t, done, "the stream to end")
	frames := w.frames(t)
	require.Len(t, frames, 1)
	errObj, ok := frames[0]["error"].(map[string]any)
	require.True(t, ok, "frame: %v", frames[0])
	assert.Equal(t, errSubscriptionStreamOverflow.Error(), errObj["message"])
	require.Len(t, p.messageCh, 1, "exactly one cancel")
	assert.Equal(t, cancelledNotification{RequestID: ck, Reason: cancelReasonDropped}, requireCancelled(t, <-p.messageCh))
}

// TestCancelledNotification_EndsListenStream covers a client that cancels its
// subscriptions/listen on a session. The backend gets exactly one
// notifications/cancelled, under the stream's composite key, and none from the
// proxy itself. The stream ends after what it already carried, without a
// response, and leaves no route, waiter or cancellation entry behind.
func TestCancelledNotification_EndsListenStream(t *testing.T) {
	t.Parallel()
	b := startCancelBackend(t, methodSubscriptionsListen)
	sess := establishSession(t, b.port)

	resp, reader := postSSE(b.ctx, t, b.port, sess,
		`{"jsonrpc":"2.0","id":3,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true}}}`)
	t.Cleanup(func() { _ = resp.Body.Close() })
	_, ck := b.nextHeld(t)

	const acknowledged = "notifications/subscriptions/acknowledged"
	require.NoError(t, b.proxy.ForwardResponseToClients(b.ctx, taggedNotification(t, acknowledged, ck)))
	ack := readSSEData(t, reader)
	assert.Contains(t, ack, acknowledged)
	assert.Contains(t, ack, `"`+subscriptionIDMetaKey+`":3`)

	b.cancel(t, sess, 3)
	assert.Equal(t, ck, b.nextCancelled(t)["requestId"])
	rest, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.NotContains(t, string(rest), "data:", "a cancelled stream gets no response event")
	b.noMoreNotifications(t)

	require.Eventually(t, func() bool {
		_, routed := b.proxy.subStreams.lookup(ck)
		return !routed && syncMapLen(&b.proxy.waiters) == 0 && b.proxy.cancels.size() == 0
	}, cancelWait, 10*time.Millisecond, "a cancelled stream must leave no routing state")
}
