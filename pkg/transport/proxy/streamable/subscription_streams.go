// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"

	"golang.org/x/exp/jsonrpc2"
)

// errSubscriptionStreamOverflow ends a subscription stream whose client is not
// reading fast enough; the client should reconnect with its cursor.
var errSubscriptionStreamOverflow = errors.New("stream ended: client not reading fast enough; reconnect with the last cursor")

const (
	// subscriptionIDMetaKey tags each subscription stream notification with
	// the opening request's id: the composite key on the backend side.
	subscriptionIDMetaKey = "io.modelcontextprotocol/subscriptionId"

	// eventNotificationPrefix is the method prefix of the notifications an
	// MCP Events server sends on an events/stream response.
	eventNotificationPrefix = "notifications/events/"

	// subscriptionStreamBufferSize bounds how many notifications may queue for
	// one stream whose client is not keeping up. It fills only once the
	// client's socket buffers are full too, and is sized to absorb a replay
	// burst after a reconnect. A full buffer ends the stream instead of
	// dropping a notification (see subscriptionStreamRegistry.offer): a silent
	// gap is invisible to the client, while an ended stream makes it
	// reconnect with its cursor so the server replays what was missed.
	subscriptionStreamBufferSize = 256
)

// opensSubscriptionStream reports whether method opens a subscription stream:
// a long-lived POST-SSE response carrying tagged notifications, exempt from
// requestTimeout (the server's heartbeat is its liveness signal).
func opensSubscriptionStream(method string) bool {
	return method == methodEventsStream
}

// isSubscriptionStreamNotification reports whether method is a notification
// that belongs to one subscription stream and is routed by its
// subscriptionIDMetaKey tag. notifications/events/list_changed is excluded:
// it describes the server's event catalogue, not any one stream.
func isSubscriptionStreamNotification(method string) bool {
	return strings.HasPrefix(method, eventNotificationPrefix) && method != methodEventsListChanged
}

// subscriptionStream is the delivery route of one in-flight request that
// opened a subscription stream (see opensSubscriptionStream).
type subscriptionStream struct {
	// deliver carries notifications, with the client's id restored, to the
	// handler. Only dispatchResponses sends to it; it is never closed.
	deliver chan jsonrpc2.Message
	// overflowed is closed once, when deliver was full; the handler then
	// ends the stream.
	overflowed chan struct{}
	// originalID is the client's own JSON-RPC id, restored into the tag.
	originalID jsonrpc2.ID
	// cancelOnce guards the single notifications/cancelled (see claimCancel).
	cancelOnce sync.Once
}

// newSubscriptionStreamFor returns a route for req if req opens a
// subscription stream, and nil otherwise.
func newSubscriptionStreamFor(req *jsonrpc2.Request) *subscriptionStream {
	if !opensSubscriptionStream(req.Method) {
		return nil
	}
	return &subscriptionStream{
		deliver:    make(chan jsonrpc2.Message, subscriptionStreamBufferSize),
		overflowed: make(chan struct{}),
		originalID: req.ID,
	}
}

// messages returns the stream's delivery channel, or nil for a nil stream, so
// a select on it never fires for a request that opened no stream.
func (s *subscriptionStream) messages() <-chan jsonrpc2.Message {
	if s == nil {
		return nil
	}
	return s.deliver
}

// ended returns the channel closed when the stream overflowed, or nil for a
// nil stream.
func (s *subscriptionStream) ended() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.overflowed
}

// claimCancel runs fn (the upstream cancel) unless the stream's cancel was
// already claimed: by the overflow path, the abandoning handler, or
// routeResponseToWaiter with a no-op once the response arrived. On a nil
// stream fn always runs.
func (s *subscriptionStream) claimCancel(fn func()) {
	if s == nil {
		fn()
		return
	}
	s.cancelOnce.Do(fn)
}

// subscriptionStreamRegistry maps composite keys, unique per request (see
// createWaiter), to their subscriptionStream.
type subscriptionStreamRegistry struct {
	mu      sync.Mutex
	streams map[string]*subscriptionStream
}

// newSubscriptionStreamRegistry creates an empty subscriptionStreamRegistry.
func newSubscriptionStreamRegistry() *subscriptionStreamRegistry {
	return &subscriptionStreamRegistry{streams: make(map[string]*subscriptionStream)}
}

// registerHook returns a sendCorrelatedRequest hook that registers s under the
// composite key before the request is sent (an early notification must find
// it); the func it returns removes the route. It is nil for a nil s.
func (r *subscriptionStreamRegistry) registerHook(s *subscriptionStream) func(ck string) func() {
	if s == nil {
		return nil
	}
	return func(ck string) func() {
		r.mu.Lock()
		r.streams[ck] = s
		r.mu.Unlock()
		return func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.streams[ck] == s {
				delete(r.streams, ck)
			}
		}
	}
}

// lookup returns the stream registered under ck, if any.
func (r *subscriptionStreamRegistry) lookup(ck string) (*subscriptionStream, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.streams[ck]
	return s, ok
}

// offer queues msg on s without blocking and reports whether this call
// overflowed it. On a full buffer, s is removed from the registry, onOverflow
// runs (so the cancel is claimed before the handler sees the overflow), and
// overflowed is closed. Only the call that removes s closes it, so it is
// closed at most once.
func (r *subscriptionStreamRegistry) offer(
	ck string, s *subscriptionStream, msg jsonrpc2.Message, onOverflow func(),
) (overflowed bool) {
	select {
	case s.deliver <- msg:
		return false
	default:
	}
	r.mu.Lock()
	if r.streams[ck] != s {
		r.mu.Unlock()
		return false
	}
	delete(r.streams, ck)
	r.mu.Unlock()
	if onOverflow != nil {
		onOverflow()
	}
	close(s.overflowed)
	return true
}

// routeSubscriptionNotification delivers m to the subscription stream whose
// composite key equals m's _meta[subscriptionIDMetaKey], with the client's
// own request id restored in that key. A notification without the tag, or
// whose tag matches no in-flight stream, is dropped: delivering it anywhere
// else would leak one client's notifications to another.
// On overflow the request is cancelled here, not by the handler, which may be
// blocked writing to the stalled client.
func (p *HTTPProxy) routeSubscriptionNotification(m *jsonrpc2.Request) {
	// Only _meta's subscriptionId is rewritten; every other value is kept as
	// raw JSON, so event data (e.g. integers above 2^53) passes through exact.
	var params, meta map[string]json.RawMessage
	var ck string
	if err := json.Unmarshal(m.Params, &params); err != nil {
		slog.Debug("dropping subscription notification with undecodable params", "method", m.Method)
		return
	}
	if json.Unmarshal(params["_meta"], &meta) != nil || json.Unmarshal(meta[subscriptionIDMetaKey], &ck) != nil {
		ck = ""
	}
	s, ok := p.subStreams.lookup(ck)
	if !ok {
		slog.Debug("dropping subscription notification for no in-flight stream", "method", m.Method)
		return
	}

	data, err := restoreSubscriptionID(params, meta, s.originalID)
	if err != nil {
		slog.Error("failed to restore subscriptionId on subscription notification", "error", err)
		return
	}
	p.subStreams.offer(ck, s, &jsonrpc2.Request{Method: m.Method, Params: data}, func() {
		slog.Warn("ending subscription stream: its client is not reading fast enough; the client must reconnect")
		s.claimCancel(func() { p.sendCancelled(ck, cancelReasonSlowClient) })
	})
}

// restoreSubscriptionID returns params re-encoded with
// _meta[subscriptionIDMetaKey] set to the client's id.
func restoreSubscriptionID(params, meta map[string]json.RawMessage, id jsonrpc2.ID) ([]byte, error) {
	rawID, err := json.Marshal(id.Raw())
	if err != nil {
		return nil, err
	}
	meta[subscriptionIDMetaKey] = rawID
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	params["_meta"] = rawMeta
	return json.Marshal(params)
}
