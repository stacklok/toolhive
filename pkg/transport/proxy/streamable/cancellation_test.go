// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"
)

// cancelWait bounds every wait in these tests. It is far below the proxy's
// default requestTimeout (60s), so a request that only ends when the proxy
// gives up on it fails the test instead of passing slowly.
const cancelWait = 5 * time.Second

// cancelBackend is a fake stdio backend for the cancellation tests. It answers
// every request with an empty result except those whose method is in hold,
// which it reports on held and leaves in flight until the test answers them.
// Notifications other than notifications/initialized are reported on notifs.
type cancelBackend struct {
	proxy  *HTTPProxy
	ctx    context.Context
	port   int
	held   chan *jsonrpc2.Request
	notifs chan *jsonrpc2.Request
}

func startCancelBackend(t *testing.T, hold ...string) *cancelBackend {
	t.Helper()
	port := pickFreePort(t)
	proxy, ctx := startProxyOnly(t, port)
	b := &cancelBackend{
		proxy: proxy, ctx: ctx, port: port,
		held:   make(chan *jsonrpc2.Request, 4),
		notifs: make(chan *jsonrpc2.Request, 4),
	}
	go func() {
		for {
			select {
			case msg := <-proxy.GetMessageChannel():
				req, ok := msg.(*jsonrpc2.Request)
				switch {
				case !ok:
				case !req.ID.IsValid():
					if req.Method != "notifications/initialized" {
						b.report(b.notifs, req)
					}
				case slices.Contains(hold, req.Method):
					b.report(b.held, req)
				default:
					b.answer(req)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return b
}

func (b *cancelBackend) report(ch chan<- *jsonrpc2.Request, req *jsonrpc2.Request) {
	select {
	case ch <- req:
	case <-b.ctx.Done():
	}
}

func (b *cancelBackend) answer(req *jsonrpc2.Request) {
	resp, _ := jsonrpc2.NewResponse(req.ID, map[string]any{}, nil)
	_ = b.proxy.ForwardResponseToClients(b.ctx, resp)
}

// nextHeld returns the next held request to reach the backend and the id the
// backend received it under (the proxy's composite key).
func (b *cancelBackend) nextHeld(t *testing.T) (*jsonrpc2.Request, string) {
	t.Helper()
	select {
	case req := <-b.held:
		ck, ok := req.ID.Raw().(string)
		require.True(t, ok, "the backend must receive a composite string id")
		return req, ck
	case <-time.After(cancelWait):
		require.FailNow(t, "timed out waiting for a request to reach the backend")
		return nil, ""
	}
}

// nextCancelled returns the params of the next notification to reach the
// backend, which must be a notifications/cancelled.
func (b *cancelBackend) nextCancelled(t *testing.T) map[string]any {
	t.Helper()
	select {
	case n := <-b.notifs:
		require.Equal(t, methodCancelled, n.Method)
		var params map[string]any
		require.NoError(t, json.Unmarshal(n.Params, &params))
		return params
	case <-time.After(cancelWait):
		require.FailNow(t, "the cancellation never reached the backend")
		return nil
	}
}

// noMoreNotifications asserts nothing else reaches the backend for a while.
func (b *cancelBackend) noMoreNotifications(t *testing.T) {
	t.Helper()
	select {
	case n := <-b.notifs:
		assert.Failf(t, "unexpected notification at the backend", "%s %s", n.Method, n.Params)
	case <-time.After(200 * time.Millisecond):
	}
}

// cancel posts a notifications/cancelled for requestID on sessID.
func (b *cancelBackend) cancel(t *testing.T, sessID string, requestID any) {
	t.Helper()
	params, err := json.Marshal(map[string]any{"requestId": requestID, "reason": "user cancelled"})
	require.NoError(t, err)
	resp, _ := postJSON(t, b.port, sessID,
		fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":%s}`, params))
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
}

// postResult is how a request posted by postAsync ended.
type postResult struct {
	status int
	body   string
	err    error
}

// postAsync POSTs body for sessID in the background, with Accept:
// text/event-stream when sse is set, and reports the response once the proxy
// has finished it. Cancelling ctx closes the request, as a client that gives
// up on it does.
func (b *cancelBackend) postAsync(ctx context.Context, sessID, body string, sse bool) <-chan postResult {
	done := make(chan postResult, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			fmt.Sprintf("http://127.0.0.1:%d%s", b.port, StreamableHTTPEndpoint), strings.NewReader(body))
		if err != nil {
			done <- postResult{err: err}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", sessID)
		if sse {
			req.Header.Set("Accept", "text/event-stream")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- postResult{err: err}
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		done <- postResult{status: resp.StatusCode, body: string(data), err: err}
	}()
	return done
}

func awaitPost(t *testing.T, done <-chan postResult) postResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(cancelWait):
		require.FailNow(t, "the request did not end promptly")
		return postResult{}
	}
}

// requireEndedWithoutResponse checks how a request the client cancelled ends:
// with no JSON-RPC response, neither the backend's nor a timeout error. A
// request whose response had not started yet gets 202 and no body; an SSE
// stream that had already started closes without an event.
func requireEndedWithoutResponse(t *testing.T, res postResult, streamStarted bool) {
	t.Helper()
	require.NoError(t, res.err)
	if streamStarted {
		require.Equal(t, http.StatusOK, res.status)
		require.NotContains(t, res.body, "data:", "a cancelled request must get no response event")
		return
	}
	require.Equal(t, http.StatusAccepted, res.status)
	require.Empty(t, res.body)
}

// responseModes runs a test once with a JSON response and once with an SSE one.
var responseModes = []struct {
	name string
	sse  bool
}{
	{name: "json response", sse: false},
	{name: "sse response", sse: true},
}

const slowCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`

// TestCancelledNotification_ForwardedWithBackendRequestID verifies a client's
// notifications/cancelled reaches the backend naming the id the backend was
// sent for that request (the proxy-minted composite key), not the client's own
// id, which the backend never saw. Two sessions use the same client id for
// their in-flight calls: only the cancelling session's call may be named. A
// cancellation for a request that is not in flight is not forwarded at all.
func TestCancelledNotification_ForwardedWithBackendRequestID(t *testing.T) {
	t.Parallel()
	b := startCancelBackend(t, "tools/call")

	sessA := establishSession(t, b.port)
	sessB := establishSession(t, b.port)
	b.postAsync(b.ctx, sessA, slowCall, true)
	_, ckA := b.nextHeld(t)
	b.postAsync(b.ctx, sessB, slowCall, true)
	_, ckB := b.nextHeld(t)
	require.NotEqual(t, ckA, ckB)

	b.cancel(t, sessA, 99)
	b.cancel(t, sessA, 1)

	// The first notification to reach the backend is A's cancellation of its
	// own call: the one for id 99 was dropped, and B's call is not named.
	params := b.nextCancelled(t)
	assert.Equal(t, ckA, params["requestId"])
	assert.Equal(t, "user cancelled", params["reason"])
	b.noMoreNotifications(t)
}

// TestCancelledNotification_AfterClientClosedRequest covers clients that close
// the POST before they send the cancellation (the go-sdk client does): the
// proxy has already released the request's waiter, but the backend is still
// working on it, so the cancellation must still reach it under the request's
// composite key.
func TestCancelledNotification_AfterClientClosedRequest(t *testing.T) {
	t.Parallel()
	for _, mode := range responseModes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			b := startCancelBackend(t, "tools/call")
			sess := establishSession(t, b.port)

			reqCtx, closeRequest := context.WithCancel(b.ctx)
			done := b.postAsync(reqCtx, sess, slowCall, mode.sse)
			_, ck := b.nextHeld(t)
			closeRequest()
			require.Error(t, awaitPost(t, done).err)
			require.Eventually(t, func() bool {
				_, waiting := b.proxy.waiters.Load(ck)
				return !waiting
			}, cancelWait, 10*time.Millisecond, "the closed request's waiter must be released")

			b.cancel(t, sess, 1)

			assert.Equal(t, ck, b.nextCancelled(t)["requestId"])
			b.noMoreNotifications(t)
		})
	}
}

// TestCancelledNotification_EndsRequestWhenBackendStaysSilent covers a backend
// that honours the cancellation and never answers the request: a client that
// keeps the POST open (the TypeScript SDK client does) must see it end right
// away, without a response, rather than when the proxy's requestTimeout
// expires.
func TestCancelledNotification_EndsRequestWhenBackendStaysSilent(t *testing.T) {
	t.Parallel()
	for _, mode := range responseModes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			b := startCancelBackend(t, "tools/call")
			sess := establishSession(t, b.port)

			done := b.postAsync(b.ctx, sess, slowCall, mode.sse)
			_, ck := b.nextHeld(t)
			b.cancel(t, sess, 1)
			assert.Equal(t, ck, b.nextCancelled(t)["requestId"])

			requireEndedWithoutResponse(t, awaitPost(t, done), mode.sse)
		})
	}
}

// TestCancelledNotification_FirstSubscribeReleasesURILock covers a first
// resources/subscribe, whose upstream forward runs under uriLocks for its uri,
// cancelled right away against a backend that never answers it. The cancelled
// forward must end like a failed one: the lock is released at once, so another
// session's subscribe for the same uri proceeds, and the cancelled session is
// not recorded as a subscriber, so that subscribe is forwarded upstream too.
func TestCancelledNotification_FirstSubscribeReleasesURILock(t *testing.T) {
	t.Parallel()
	const uri = "file:///shared"
	subscribe := `{"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"` + uri + `"}}`
	for _, mode := range responseModes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			b := startCancelBackend(t, methodResourcesSubscribe)
			sessA := establishSession(t, b.port)
			sessB := establishSession(t, b.port)

			doneA := b.postAsync(b.ctx, sessA, subscribe, mode.sse)
			_, ckA := b.nextHeld(t)
			b.cancel(t, sessA, 7)
			assert.Equal(t, ckA, b.nextCancelled(t)["requestId"])

			doneB := b.postAsync(b.ctx, sessB, subscribe, mode.sse)
			reqB, _ := b.nextHeld(t)
			b.answer(reqB)

			resB := awaitPost(t, doneB)
			require.NoError(t, resB.err)
			require.Equal(t, http.StatusOK, resB.status)
			assert.Contains(t, resB.body, `"result":{}`)
			requireEndedWithoutResponse(t, awaitPost(t, doneA), false)
			assert.Equal(t, []string{sessB}, b.proxy.routing.subscribersOf(uri))
		})
	}
}

func TestCancelIndex(t *testing.T) {
	t.Parallel()

	const ttl = time.Minute
	t0 := time.Unix(1_000_000, 0)
	one := jsonrpc2.Int64ID(1)

	tests := []struct {
		name     string
		setup    func(c *cancelIndex)
		takeSess string
		takeAt   time.Time
		want     []string
		wantLeft int
	}{
		{
			name:     "finds the session's request by its client id",
			setup:    func(c *cancelIndex) { c.add("a", one, "a|1", t0) },
			takeSess: "a", takeAt: t0, want: []string{"a|1"},
		},
		{
			name: "leaves another session's request with the same id",
			setup: func(c *cancelIndex) {
				c.add("a", one, "a|1", t0)
				c.add("b", one, "b|1", t0)
			},
			takeSess: "a", takeAt: t0, want: []string{"a|1"}, wantLeft: 1,
		},
		{
			name:     "a string id is not the integer with the same digits",
			setup:    func(c *cancelIndex) { c.add("a", jsonrpc2.StringID("1"), "a|1", t0) },
			takeSess: "a", takeAt: t0, wantLeft: 1,
		},
		{
			name: "takes every request of the session reusing the id",
			setup: func(c *cancelIndex) {
				c.add("a", one, "a|1", t0)
				c.add("a", one, "a|2", t0)
			},
			takeSess: "a", takeAt: t0, want: []string{"a|1", "a|2"},
		},
		{
			name: "a request the backend answered is gone",
			setup: func(c *cancelIndex) {
				c.add("a", one, "a|1", t0)
				c.remove("a|1")
			},
			takeSess: "a", takeAt: t0,
		},
		{
			name:     "a request stays cancellable until its ttl",
			setup:    func(c *cancelIndex) { c.add("a", one, "a|1", t0) },
			takeSess: "a", takeAt: t0.Add(ttl - time.Nanosecond), want: []string{"a|1"},
		},
		{
			name:     "an expired request is dropped, not taken",
			setup:    func(c *cancelIndex) { c.add("a", one, "a|1", t0) },
			takeSess: "a", takeAt: t0.Add(ttl),
		},
		{
			name: "add sweeps expired requests",
			setup: func(c *cancelIndex) {
				c.add("a", one, "a|1", t0)
				c.add("b", one, "b|1", t0.Add(ttl))
			},
			takeSess: "c", takeAt: t0.Add(ttl), wantLeft: 1,
		},
		{
			name:     "a subscription stream stays cancellable past the ttl",
			setup:    func(c *cancelIndex) { c.addStream("a", one, "a|1", t0) },
			takeSess: "a", takeAt: t0.Add(10 * ttl), want: []string{"a|1"},
		},
		{
			name: "add does not sweep a subscription stream",
			setup: func(c *cancelIndex) {
				c.addStream("a", one, "a|1", t0)
				c.add("b", one, "b|1", t0.Add(10*ttl))
			},
			takeSess: "c", takeAt: t0.Add(10 * ttl), wantLeft: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newCancelIndex(ttl)
			tc.setup(c)

			var got []string
			for _, e := range c.take(tc.takeSess, one, tc.takeAt) {
				got = append(got, e.ck)
			}
			slices.Sort(got)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantLeft, c.size())
		})
	}
}

func TestCancelledRequestID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params string
		want   jsonrpc2.ID
		wantOK bool
	}{
		{name: "string id", params: `{"requestId":"abc"}`, want: jsonrpc2.StringID("abc"), wantOK: true},
		{name: "integer id", params: `{"requestId":7,"reason":"x"}`, want: jsonrpc2.Int64ID(7), wantOK: true},
		{name: "integer id above 2^53 stays exact", params: `{"requestId":9007199254740993}`,
			want: jsonrpc2.Int64ID(9007199254740993), wantOK: true},
		{name: "fractional id", params: `{"requestId":1.5}`},
		{name: "null id", params: `{"requestId":null}`},
		{name: "no requestId", params: `{"reason":"x"}`},
		{name: "positional params", params: `[1]`},
		{name: "no params", params: ``},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := cancelledRequestID(json.RawMessage(tc.params))
			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

// TestRewriteRequestParam verifies only the named member changes: every other
// member reaches the backend as the client sent it, including integers above
// 2^53 that a float64 round trip would round.
func TestRewriteRequestParam(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		params string
		want   map[string]string
	}{
		{
			name:   "replaces the member and keeps the others exact",
			params: `{"requestId":1,"reason":"x","_meta":{"trace":9007199254740993}}`,
			want: map[string]string{
				"requestId": `"sess|tok"`, "reason": `"x"`, "_meta": `{"trace":9007199254740993}`,
			},
		},
		{name: "adds the member when absent", params: `{"reason":"x"}`,
			want: map[string]string{"requestId": `"sess|tok"`, "reason": `"x"`}},
		{name: "creates params when there are none", params: ``,
			want: map[string]string{"requestId": `"sess|tok"`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := &jsonrpc2.Request{Method: methodCancelled, Params: json.RawMessage(tc.params)}
			got, err := rewriteRequestParam(req, "requestId", "sess|tok")
			require.NoError(t, err)
			assert.Equal(t, methodCancelled, got.Method)
			assert.Equal(t, tc.params, string(req.Params), "the caller's request must not be modified")

			var members map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(got.Params, &members))
			gotMembers := map[string]string{}
			for k, v := range members {
				gotMembers[k] = string(v)
			}
			assert.Equal(t, tc.want, gotMembers)
		})
	}
}
