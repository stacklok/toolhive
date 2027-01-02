// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"

	"golang.org/x/exp/jsonrpc2"
)

// errSubscriptionStreamOverflow ends a stream that lost messages (slow client, dropped response).
var errSubscriptionStreamOverflow = errors.New("stream ended: messages for it were dropped; reconnect with any last cursor")

const (
	// subscriptionIDMetaKey tags each stream notification with the request's id.
	subscriptionIDMetaKey = "io.modelcontextprotocol/subscriptionId"

	// eventNotificationPrefix is the method prefix of events/stream notifications.
	eventNotificationPrefix = "notifications/events/"

	// subscriptionStreamBufferSize bounds the notifications queued per stream,
	// sized for a replay burst; a full buffer ends the stream (see offer).
	subscriptionStreamBufferSize = 256

	// maxSubscriptionRequestIDLen bounds a stream request's string id, which
	// every queued notification carries: 8 MiB (the body limit) times the buffer.
	maxSubscriptionRequestIDLen = 256
)

// opensSubscriptionStream reports whether method opens a stream (no requestTimeout).
func opensSubscriptionStream(method string) bool {
	return method == methodEventsStream || method == methodSubscriptionsListen
}

// isSubscriptionStreamNotification reports whether method belongs to an events/stream.
// list_changed does not: it describes the catalogue, not a stream.
func isSubscriptionStreamNotification(method string) bool {
	return strings.HasPrefix(method, eventNotificationPrefix) && method != methodEventsListChanged
}

// subscriptionStream is the delivery route of one in-flight stream request.
type subscriptionStream struct {
	// method is the request's method, which decides what the stream takes (see takes).
	method string
	// deliver carries notifications to the handler; never closed.
	deliver chan jsonrpc2.Message
	// overflowed is closed once, when deliver was full.
	overflowed chan struct{}
	// originalID is the client's own JSON-RPC id, restored into the tag.
	originalID jsonrpc2.ID
	// cancelOnce guards the single notifications/cancelled (see claimCancel).
	cancelOnce sync.Once
}

// streamIDTooLong reports whether req opens a stream with a string id over the limit.
func streamIDTooLong(req *jsonrpc2.Request) bool {
	id, _ := req.ID.Raw().(string)
	return opensSubscriptionStream(req.Method) && len(id) > maxSubscriptionRequestIDLen
}

// newSubscriptionStreamFor returns a route for req if it opens a stream, else nil.
func newSubscriptionStreamFor(req *jsonrpc2.Request) *subscriptionStream {
	if !opensSubscriptionStream(req.Method) {
		return nil
	}
	return &subscriptionStream{
		method:     req.Method,
		deliver:    make(chan jsonrpc2.Message, subscriptionStreamBufferSize),
		overflowed: make(chan struct{}),
		originalID: req.ID,
	}
}

// takes reports whether s carries a notification with method that is tagged for it:
// an events/stream only its events, a listen stream any but progress, which is
// routed by its token (see routeProgress).
func (s *subscriptionStream) takes(method string) bool {
	if s.method == methodSubscriptionsListen {
		return method != methodProgress
	}
	return isSubscriptionStreamNotification(method)
}

// messages returns the delivery channel, nil for a nil stream (never selected).
func (s *subscriptionStream) messages() <-chan jsonrpc2.Message {
	if s == nil {
		return nil
	}
	return s.deliver
}

// ended returns the channel closed on overflow, nil for a nil stream.
func (s *subscriptionStream) ended() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.overflowed
}

// claimCancel runs fn (the upstream cancel) unless the overflow path, the
// handler or the response (a no-op) claimed it. On a nil stream fn always runs.
func (s *subscriptionStream) claimCancel(fn func()) {
	if s == nil {
		fn()
		return
	}
	s.cancelOnce.Do(fn)
}

// subscriptionStreamRegistry maps composite keys (see createWaiter) to streams.
type subscriptionStreamRegistry struct {
	mu      sync.Mutex
	streams map[string]*subscriptionStream
}

func newSubscriptionStreamRegistry() *subscriptionStreamRegistry {
	return &subscriptionStreamRegistry{streams: make(map[string]*subscriptionStream)}
}

// registerHook returns a hook registering s before the send (see sendCorrelatedRequest).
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

// take removes and returns the stream under ck, if any.
func (r *subscriptionStreamRegistry) take(ck string) (*subscriptionStream, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.streams[ck]
	delete(r.streams, ck)
	return s, ok
}

// lookup returns the stream registered under ck, if any.
func (r *subscriptionStreamRegistry) lookup(ck string) (*subscriptionStream, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.streams[ck]
	return s, ok
}

// offer queues msg on s without blocking and reports whether it overflowed s: s is
// removed, onOverflow runs (before the handler sees it), and overflowed is closed once.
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

// endStreamOfDroppedMessage ends, as on overflow, the stream a dropped message is
// for: a final response it would never get, or a notification it would miss.
func (p *HTTPProxy) endStreamOfDroppedMessage(msg jsonrpc2.Message) {
	ck, cancel := "", func() {} // the backend has finished a response's request
	if m, ok := msg.(*jsonrpc2.Response); ok {
		ck, _ = m.ID.Raw().(string)
	} else if m, ok := msg.(*jsonrpc2.Request); ok && !m.ID.IsValid() && hasSubscriptionTag(m.Params) {
		_, _, ck, _ = decodeSubscriptionTag(m.Params)
		if s, ok := p.subStreams.lookup(ck); !ok || !s.takes(m.Method) {
			return
		}
		cancel = func() { p.sendCancelled(ck, cancelReasonDropped) }
	}
	if s, ok := p.subStreams.take(ck); ok {
		s.claimCancel(cancel)
		close(s.overflowed)
	}
}

// decodeSubscriptionTag decodes stream notification params, or a result, and
// returns its members, their _meta and the stream key its tag names, "" if none.
func decodeSubscriptionTag(raw json.RawMessage) (params, meta map[string]json.RawMessage, ck string, err error) {
	if err = json.Unmarshal(raw, &params); err != nil {
		return nil, nil, "", err
	}
	if json.Unmarshal(params["_meta"], &meta) != nil || json.Unmarshal(meta[subscriptionIDMetaKey], &ck) != nil {
		ck = ""
	}
	return params, meta, ck, nil
}

// hasSubscriptionTag reports whether raw, notification params, names a stream in
// its tag, even one that cannot exist: such a notification is for nobody else.
func hasSubscriptionTag(raw json.RawMessage) bool {
	// Skips decoding all other params. Not the full key: an encoder may escape its slash.
	if !bytes.Contains(raw, []byte("subscriptionId")) {
		return false
	}
	_, meta, _, _ := decodeSubscriptionTag(raw)
	_, ok := meta[subscriptionIDMetaKey]
	return ok
}

// routeSubscriptionNotification delivers m, its id restored, to the stream its tag
// names if that stream takes it, else drops it. On overflow it cancels: the handler
// may be stuck writing.
func (p *HTTPProxy) routeSubscriptionNotification(m *jsonrpc2.Request) {
	// Only the tag is rewritten; the rest stays raw JSON, so event data passes exact.
	params, meta, ck, err := decodeSubscriptionTag(m.Params)
	s, ok := p.subStreams.lookup(ck)
	if err != nil || !ok || !s.takes(m.Method) {
		//nolint:gosec // G706: method is from parsed JSON-RPC request
		slog.Debug("dropping subscription notification: undecodable, or no in-flight stream takes it", "method", m.Method)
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

// restoreSubscriptionID returns params with the client's id in the tag.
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
