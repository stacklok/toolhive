// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"
	"sync"

	"golang.org/x/sync/semaphore"
)

// CallFunc makes one tool call for the child, in the parent. It returns the
// JSON-encoded mcp.CallToolResult, or an error whose message the script sees.
type CallFunc func(ctx context.Context, name string, args map[string]any) (json.RawMessage, error)

// errProtocol marks a child that broke the protocol.
var errProtocol = errors.New("script sandbox protocol violation")

// errNoResult marks a child that closed its output without sending Done,
// which it does only by exiting.
var errNoResult = errors.New("sandbox exited without a result")

// argumentBudget is how many bytes of encoded tool arguments the parent holds
// for one child's calls in flight. ParallelMax alone does not bound that
// memory: each call may carry up to MaxMessageBytes, which decodes to several
// times as much.
const argumentBudget = MaxMessageBytes

// Serve sends start to the child at the other end of conn, answers its tool
// calls with call, and returns the child's Done message.
//
// The child is untrusted: Serve calls only the tools named in start, answers
// at most start.ParallelMax calls at a time (when set) holding at most
// argumentBudget bytes of their arguments, recovers a call that panics, and
// fails on any message it did not expect. Before it returns, it closes its
// side of conn, cancels the calls it is still making and waits for them, so
// call never runs after Serve has returned.
func Serve(ctx context.Context, conn *Conn, start *Start, call CallFunc) (*Done, error) {
	if err := conn.Send(&Message{Start: start}); err != nil {
		if errors.Is(err, ErrMessageTooLarge) {
			return nil, fmt.Errorf("script and data are larger than %d MiB", MaxMessageBytes>>20)
		}
		// The child stopped reading before it got the script.
		return nil, fmt.Errorf("%w: %w", errProtocol, errNoResult)
	}

	s := &server{
		conn:     conn,
		call:     call,
		tools:    make(map[string]bool, len(start.Tools)),
		inFlight: make(map[uint64]bool),
		budget:   semaphore.NewWeighted(argumentBudget),
	}
	if start.ParallelMax > 0 {
		s.slots = semaphore.NewWeighted(int64(start.ParallelMax))
	}
	for _, t := range start.Tools {
		s.tools[t.Name] = true
	}
	callCtx, cancelCalls := context.WithCancel(ctx)
	defer func() {
		cancelCalls()
		// Unblocks a reply stuck on a child that stopped reading.
		conn.closeWrite()
		s.wg.Wait()
	}()

	for {
		msg, err := receiveFromChild(conn)
		if err != nil {
			return nil, err
		}
		if msg.Done != nil {
			return msg.Done, nil
		}
		if err := s.handleCall(callCtx, msg.Call); err != nil {
			return nil, fmt.Errorf("%w: %w", errProtocol, err)
		}
	}
}

// receiveFromChild returns the child's next message, which holds exactly one
// of Call and Done.
func receiveFromChild(conn *Conn) (*Message, error) {
	msg, err := conn.Receive()
	switch {
	case errors.Is(err, io.EOF):
		return nil, fmt.Errorf("%w: %w", errProtocol, errNoResult)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errProtocol, err)
	case msg.Start != nil, msg.Reply != nil, (msg.Call == nil) == (msg.Done == nil):
		return nil, fmt.Errorf("%w: unexpected message", errProtocol)
	}
	return msg, nil
}

// server answers one child's calls.
type server struct {
	conn  *Conn
	call  CallFunc
	tools map[string]bool
	// slots bounds the calls answered at once; nil means no bound.
	slots *semaphore.Weighted
	// budget bounds the encoded argument bytes of the calls in flight.
	budget *semaphore.Weighted
	wg     sync.WaitGroup
	// mu guards inFlight, the IDs of the calls not yet answered.
	mu       sync.Mutex
	inFlight map[uint64]bool
}

// handleCall validates c and answers it on a new goroutine. It blocks while
// the maximum number of calls, or of argument bytes, is in flight, so a child
// that sends more stops being read until a call finishes. It decodes the
// arguments only once they fit in the budget.
func (s *server) handleCall(ctx context.Context, c *Call) error {
	if !s.tools[c.Name] {
		return fmt.Errorf("unknown tool %q", c.Name)
	}
	s.mu.Lock()
	if s.inFlight[c.ID] {
		s.mu.Unlock()
		return fmt.Errorf("call ID %d is already in use", c.ID)
	}
	s.inFlight[c.ID] = true
	s.mu.Unlock()

	// Receive caps a message at MaxMessageBytes, so the weight fits.
	weight := int64(max(1, len(c.Arguments)))
	if err := s.budget.Acquire(ctx, weight); err != nil {
		return err
	}
	if s.slots != nil {
		if err := s.slots.Acquire(ctx, 1); err != nil {
			s.budget.Release(weight)
			return err
		}
	}
	release := func() {
		s.budget.Release(weight)
		if s.slots != nil {
			s.slots.Release(1)
		}
	}

	decoded, err := DecodeValue(c.Arguments)
	if err != nil {
		release()
		return err
	}
	args, ok := decoded.(map[string]any)
	if decoded != nil && !ok {
		release()
		return fmt.Errorf("arguments of call %d are not an object", c.ID)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		reply := s.answer(ctx, c.ID, c.Name, args)
		release()
		s.mu.Lock()
		delete(s.inFlight, c.ID)
		s.mu.Unlock()
		// A failed send means the child is gone; Serve sees that on its
		// next Receive. A result too large to send still gets an answer,
		// so the script does not wait for one until its deadline.
		if err := s.conn.Send(&Message{Reply: reply}); errors.Is(err, ErrMessageTooLarge) {
			_ = s.conn.Send(&Message{Reply: &Reply{
				ID: c.ID, Error: fmt.Sprintf("tool result is larger than %d MiB", MaxMessageBytes>>20),
			}})
		}
	}()
	return nil
}

// answer makes one call. A panic in it fails only that call: in the
// script's own process a panicking call would have been recovered too, by
// parallel()'s worker or by the request's recovery middleware.
func (s *server) answer(ctx context.Context, id uint64, name string, args map[string]any) (reply *Reply) {
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "script sandbox: tool call panicked",
				"tool", name, "panic", r, "stack", string(debug.Stack()))
			reply = &Reply{ID: id, Error: "tool call failed"}
		}
	}()
	result, err := s.call(ctx, name, args)
	if err != nil {
		return &Reply{ID: id, Error: err.Error()}
	}
	return &Reply{ID: id, Result: result}
}
