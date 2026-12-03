// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValueRoundTrip pins that a value keeps its Go type across the process
// boundary. Cedar maps int64 to Long and float64 to Decimal, so a whole float
// that came back as an int64 would change what an argument policy sees.
func TestValueRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   any
		want any
	}{
		{name: "nil", in: nil, want: nil},
		{name: "bool", in: true, want: true},
		{name: "int64", in: int64(42), want: int64(42)},
		{name: "negative int64", in: int64(-7), want: int64(-7)},
		{name: "max int64", in: int64(1<<63 - 1), want: int64(1<<63 - 1)},
		{name: "whole float stays a float", in: 1.0, want: 1.0},
		{name: "fractional float", in: 2.5, want: 2.5},
		{name: "large whole float", in: 1e20, want: 1e20},
		{name: "float needing an exponent", in: 1e300, want: 1e300},
		{name: "string", in: "a\nb", want: "a\nb"},
		{name: "int from a Go caller", in: 3, want: int64(3)},
		{name: "json.Number integer", in: json.Number("12"), want: int64(12)},
		{name: "json.Number fraction", in: json.Number("1.5"), want: 1.5},
		{
			name: "nested",
			in:   map[string]any{"l": []any{int64(1), 1.0, "x", nil}, "m": map[string]any{"f": 0.0}},
			want: map[string]any{"l": []any{int64(1), 1.0, "x", nil}, "m": map[string]any{"f": 0.0}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := EncodeValue(tc.in)
			require.NoError(t, err)
			got, err := DecodeValue(raw)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEncodeValue_RejectsNonFinite(t *testing.T) {
	t.Parallel()
	_, err := EncodeValue(map[string]any{"x": []any{1.0, math.NaN()}})
	require.Error(t, err)
}

// pipePair connects a parent-side Conn to a fake child-side Conn.
func pipePair(t *testing.T) (parent, child *Conn) {
	t.Helper()
	toChildR, toChildW := io.Pipe()
	toParentR, toParentW := io.Pipe()
	t.Cleanup(func() {
		_ = toChildW.Close()
		_ = toParentW.Close()
	})
	return NewConn(toParentR, toChildW), NewConn(toChildR, toParentW)
}

// serveAsync runs Serve in the background and returns a function that waits
// for its result, failing the test if it does not return in time.
func serveAsync(t *testing.T, conn *Conn, start *Start, call CallFunc) func() (*Done, error) {
	t.Helper()
	type result struct {
		done *Done
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		done, err := Serve(context.Background(), conn, start, call)
		ch <- result{done, err}
	}()
	return func() (*Done, error) {
		select {
		case r := <-ch:
			return r.done, r.err
		case <-time.After(5 * time.Second):
			t.Fatal("Serve did not return")
			return nil, nil
		}
	}
}

func receiveStart(t *testing.T, child *Conn) *Start {
	t.Helper()
	msg, err := child.Receive()
	require.NoError(t, err)
	require.NotNil(t, msg.Start)
	return msg.Start
}

func TestServe(t *testing.T) {
	t.Parallel()

	echo := func(_ context.Context, name string, args map[string]any) (json.RawMessage, error) {
		if name == "fail" {
			return nil, errors.New("tool said no")
		}
		return json.Marshal(map[string]any{"name": name, "args": args})
	}
	start := &Start{Script: "return 1", Tools: []ToolInfo{{Name: "echo"}, {Name: "fail"}}, ParallelMax: 2}

	t.Run("answers calls and returns the child's result", func(t *testing.T) {
		t.Parallel()
		parent, child := pipePair(t)
		wait := serveAsync(t, parent, start, echo)

		got := receiveStart(t, child)
		assert.Equal(t, start.Script, got.Script)

		args, err := EncodeValue(map[string]any{"n": int64(1), "f": 1.0})
		require.NoError(t, err)
		require.NoError(t, child.Send(&Message{Call: &Call{ID: 1, Name: "echo", Arguments: args}}))
		require.NoError(t, child.Send(&Message{Call: &Call{ID: 2, Name: "fail"}}))
		replies := map[uint64]*Reply{}
		for range 2 {
			msg, err := child.Receive()
			require.NoError(t, err)
			require.NotNil(t, msg.Reply)
			replies[msg.Reply.ID] = msg.Reply
		}
		assert.JSONEq(t, `{"name":"echo","args":{"n":1,"f":1}}`, string(replies[1].Result))
		assert.Empty(t, replies[1].Error)
		assert.Equal(t, "tool said no", replies[2].Error)

		require.NoError(t, child.Send(&Message{Done: &Done{Result: json.RawMessage(`"ok"`), Stats: Stats{Steps: 3}}}))
		done, err := wait()
		require.NoError(t, err)
		assert.JSONEq(t, `"ok"`, string(done.Result))
		assert.Equal(t, uint64(3), done.Stats.Steps)
	})

	t.Run("passes argument types through unchanged", func(t *testing.T) {
		t.Parallel()
		parent, child := pipePair(t)
		var gotArgs map[string]any
		call := func(_ context.Context, _ string, args map[string]any) (json.RawMessage, error) {
			gotArgs = args
			return json.RawMessage(`null`), nil
		}
		wait := serveAsync(t, parent, start, call)
		receiveStart(t, child)

		args, err := EncodeValue(map[string]any{"n": int64(1), "f": 1.0})
		require.NoError(t, err)
		require.NoError(t, child.Send(&Message{Call: &Call{ID: 1, Name: "echo", Arguments: args}}))
		_, err = child.Receive()
		require.NoError(t, err)
		require.NoError(t, child.Send(&Message{Done: &Done{}}))
		_, err = wait()
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"n": int64(1), "f": 1.0}, gotArgs)
	})

	t.Run("replies with an error to a result over the message limit", func(t *testing.T) {
		t.Parallel()
		parent, child := pipePair(t)
		big := func(context.Context, string, map[string]any) (json.RawMessage, error) {
			return json.Marshal(strings.Repeat("a", MaxMessageBytes))
		}
		wait := serveAsync(t, parent, start, big)
		receiveStart(t, child)

		require.NoError(t, child.Send(&Message{Call: &Call{ID: 9, Name: "echo"}}))
		msg, err := child.Receive()
		require.NoError(t, err)
		require.NotNil(t, msg.Reply)
		assert.Equal(t, uint64(9), msg.Reply.ID)
		assert.Contains(t, msg.Reply.Error, "tool result is larger than")
		require.NoError(t, child.Send(&Message{Done: &Done{}}))
		_, err = wait()
		require.NoError(t, err)
	})

	protocolErrors := []struct {
		name string
		send func(*Conn) error
		want string
	}{
		{
			name: "call to a tool the script was not given",
			send: func(c *Conn) error { return c.Send(&Message{Call: &Call{ID: 1, Name: "admin"}}) },
			want: `unknown tool "admin"`,
		},
		{
			name: "reused call ID",
			send: func(c *Conn) error {
				block := &Message{Call: &Call{ID: 1, Name: "block"}}
				if err := c.Send(block); err != nil {
					return err
				}
				return c.Send(block)
			},
			want: "call ID 1 is already in use",
		},
		{
			name: "message the child may not send",
			send: func(c *Conn) error { return c.Send(&Message{Reply: &Reply{ID: 1}}) },
			want: "unexpected message",
		},
		{
			name: "malformed message",
			send: func(c *Conn) error { _, err := c.w.Write([]byte("{\n")); return err },
			want: "malformed message",
		},
		{
			name: "line over the message limit",
			send: func(c *Conn) error {
				_, err := c.w.Write([]byte(strings.Repeat("a", MaxMessageBytes+1) + "\n"))
				return err
			},
			want: ErrMessageTooLarge.Error(),
		},
		{
			name: "exit without a result",
			send: func(c *Conn) error { return c.w.(io.Closer).Close() },
			want: "without a result",
		},
	}
	for _, tc := range protocolErrors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parent, child := pipePair(t)
			release := make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			block := func(ctx context.Context, name string, _ map[string]any) (json.RawMessage, error) {
				if name == "block" {
					select {
					case <-release:
					case <-ctx.Done():
					}
				}
				return json.RawMessage(`null`), nil
			}
			tools := &Start{Tools: []ToolInfo{{Name: "block"}}, ParallelMax: 2}
			wait := serveAsync(t, parent, tools, block)
			receiveStart(t, child)
			// Drain whatever the parent sends so its writes never block.
			go func() {
				for {
					if _, err := child.Receive(); err != nil {
						return
					}
				}
			}()

			go func() { _ = tc.send(child) }()
			_, err := wait()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestServe_ChildGoneBeforeStart(t *testing.T) {
	t.Parallel()
	toChildR, toChildW := io.Pipe()
	require.NoError(t, toChildR.Close())
	toParentR, toParentW := io.Pipe()
	t.Cleanup(func() { _ = toParentW.Close() })

	_, err := Serve(context.Background(), NewConn(toParentR, toChildW), &Start{Script: "return 1"}, nil)
	require.ErrorIs(t, err, errNoResult)
}

func TestServe_RecoversToolCallPanic(t *testing.T) {
	t.Parallel()
	parent, child := pipePair(t)
	call := func(context.Context, string, map[string]any) (json.RawMessage, error) {
		panic("backend client bug")
	}
	wait := serveAsync(t, parent, &Start{Tools: []ToolInfo{{Name: "boom"}}}, call)
	receiveStart(t, child)

	require.NoError(t, child.Send(&Message{Call: &Call{ID: 1, Name: "boom"}}))
	msg, err := child.Receive()
	require.NoError(t, err)
	require.NotNil(t, msg.Reply)
	assert.Equal(t, "tool call failed", msg.Reply.Error)
	assert.NotContains(t, msg.Reply.Error, "backend client bug", "the panic value must not reach the script")

	require.NoError(t, child.Send(&Message{Done: &Done{}}))
	_, err = wait()
	require.NoError(t, err)
}

// TestServe_ArgumentBudget pins that the parent holds at most MaxMessageBytes
// of tool arguments for calls in flight, whatever ParallelMax allows.
func TestServe_ArgumentBudget(t *testing.T) {
	t.Parallel()
	parent, child := pipePair(t)
	started := make(chan string, 2)
	release := make(chan struct{})
	call := func(_ context.Context, _ string, args map[string]any) (json.RawMessage, error) {
		started <- args["k"].(string)
		<-release
		return json.RawMessage(`null`), nil
	}
	wait := serveAsync(t, parent, &Start{Tools: []ToolInfo{{Name: "t"}}, ParallelMax: 10}, call)
	receiveStart(t, child)

	big := func(k string) json.RawMessage {
		raw, err := EncodeValue(map[string]any{"k": k, "pad": strings.Repeat("a", MaxMessageBytes/2)})
		require.NoError(t, err)
		return raw
	}
	require.NoError(t, child.Send(&Message{Call: &Call{ID: 1, Name: "t", Arguments: big("first")}}))
	require.NoError(t, child.Send(&Message{Call: &Call{ID: 2, Name: "t", Arguments: big("second")}}))
	assert.Equal(t, "first", <-started)
	select {
	case k := <-started:
		t.Fatalf("call %q started while the first held more than half the budget", k)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	assert.Equal(t, "second", <-started)
	for range 2 {
		_, err := child.Receive()
		require.NoError(t, err)
	}
	require.NoError(t, child.Send(&Message{Done: &Done{}}))
	_, err := wait()
	require.NoError(t, err)
}

// TestServe_ChildStopsReading pins that Serve returns on a protocol
// violation even while a reply is stuck on a child that stopped reading.
func TestServe_ChildStopsReading(t *testing.T) {
	t.Parallel()
	parent, child := pipePair(t)
	call := func(context.Context, string, map[string]any) (json.RawMessage, error) {
		return json.RawMessage(`"reply nobody reads"`), nil
	}
	wait := serveAsync(t, parent, &Start{Tools: []ToolInfo{{Name: "t"}}}, call)
	receiveStart(t, child)

	// The pipe is unbuffered, so the reply blocks until the child reads it,
	// which it never does.
	require.NoError(t, child.Send(&Message{Call: &Call{ID: 1, Name: "t"}}))
	require.NoError(t, child.Send(&Message{Reply: &Reply{ID: 1}}))
	_, err := wait()
	require.ErrorIs(t, err, errProtocol)
}
