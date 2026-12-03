// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package sandbox runs a script in a child process under an OS memory limit
// and carries its tool calls back to the parent.
//
// Starlark checks its step budget and cancellation only between steps, and a
// single expression such as "a" * 1_000_000_000 allocates its whole result in
// one step, so no in-process check can stop it. The child process is started
// from the same executable; it limits its own memory before it reads the
// script, runs it, and asks the parent to make every tool call. The parent
// keeps the caller's identity and credentials, authorizes and makes each call,
// and treats everything the child sends as untrusted.
//
// The two processes exchange newline-delimited JSON messages over the child's
// stdin and stdout, each at most MaxMessageBytes long.
package sandbox

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
)

// MaxMessageBytes caps one protocol message: the script and its data, a tool
// result, or the script's result. It matches the server's default request
// body limit. The child holds about three copies of a message while it
// decodes one (the line, the decoded value, the Starlark value), which fits
// in its memory limit next to the Go runtime's own share, and the parent's
// buffers stay small whatever the child sends.
const MaxMessageBytes = 8 << 20

// ErrMessageTooLarge is returned when a message is longer than MaxMessageBytes.
var ErrMessageTooLarge = fmt.Errorf("sandbox message is larger than %d MiB", MaxMessageBytes>>20)

// Message is one protocol message. Exactly one field is set.
type Message struct {
	// Start is the parent's first message: the script to run.
	Start *Start `json:"start,omitempty"`
	// Call is the child asking the parent to make a tool call.
	Call *Call `json:"call,omitempty"`
	// Reply is the parent's answer to a Call.
	Reply *Reply `json:"reply,omitempty"`
	// Done is the child's last message: how the script ended.
	Done *Done `json:"done,omitempty"`
}

// Start carries everything the child needs to run one script.
type Start struct {
	Script string `json:"script"`
	// Data is the script's data arguments, encoded with EncodeData and
	// decoded with DecodeData.
	Data      json.RawMessage `json:"data,omitempty"`
	Tools     []ToolInfo      `json:"tools,omitempty"`
	StepLimit uint64          `json:"stepLimit,omitempty"`
	// ParallelMax caps how many callables parallel() runs at once, and how
	// many calls the parent answers at once; zero means no cap.
	ParallelMax int `json:"parallelMax,omitempty"`
}

// ToolInfo names a tool the script may call. The child gets no way to call
// it other than a Call message.
type ToolInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Call asks the parent to call a tool. ID is unique among the child's calls
// that have not been answered yet.
type Call struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
	// Arguments is the tool's argument map, encoded with EncodeValue.
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// Reply answers the Call with the same ID: either the JSON-encoded
// mcp.CallToolResult, or the message of the error the call returned.
type Reply struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Done is how the script ended: the JSON-encoded mcp.CallToolResult it
// returned, or the message of the error it failed with.
type Done struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
	// StepLimit reports that the script failed because it used up its step
	// budget.
	StepLimit bool  `json:"stepLimit,omitempty"`
	Stats     Stats `json:"stats"`
}

// Stats mirrors script.Stats.
type Stats struct {
	Steps         uint64 `json:"steps,omitempty"`
	ParallelCalls int    `json:"parallelCalls,omitempty"`
	ParallelTasks int    `json:"parallelTasks,omitempty"`
}

// Conn reads and writes protocol messages. Receive must be called from one
// goroutine at a time; Send is safe for concurrent use.
type Conn struct {
	scanner *bufio.Scanner
	mu      sync.Mutex
	w       io.Writer
}

// NewConn returns a Conn that reads messages from r and writes them to w.
func NewConn(r io.Reader, w io.Writer) *Conn {
	scanner := bufio.NewScanner(r)
	// One byte over the limit so a line of exactly MaxMessageBytes still fits.
	scanner.Buffer(make([]byte, 0, 64<<10), MaxMessageBytes+1)
	return &Conn{scanner: scanner, w: w}
}

// Send writes msg as one line. It returns ErrMessageTooLarge, and writes
// nothing, if the encoded message is longer than MaxMessageBytes.
func (c *Conn) Send(msg *Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("encode sandbox message: %w", err)
	}
	if len(b) > MaxMessageBytes {
		return ErrMessageTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

// closeWrite closes the writing side of c, if it can be closed, so a Send
// blocked on a peer that stopped reading returns.
func (c *Conn) closeWrite() {
	if closer, ok := c.w.(io.Closer); ok {
		_ = closer.Close()
	}
}

// Receive reads the next message. It returns io.EOF once the other side has
// closed its end, and ErrMessageTooLarge for a line over the limit.
func (c *Conn) Receive() (*Message, error) {
	if !c.scanner.Scan() {
		err := c.scanner.Err()
		switch {
		case err == nil:
			return nil, io.EOF
		case errors.Is(err, bufio.ErrTooLong):
			return nil, ErrMessageTooLarge
		default:
			return nil, err
		}
	}
	var msg Message
	if err := json.Unmarshal(c.scanner.Bytes(), &msg); err != nil {
		return nil, fmt.Errorf("malformed message: %w", err)
	}
	return &msg, nil
}

// EncodeValue encodes v, a tool's arguments, as JSON so that DecodeValue
// gives back the Go types the script engine passes to a tool: integers as
// int64 and floats as float64,
// including whole floats such as 1.0, which plain JSON cannot tell apart from
// integers. Authorization tells them apart (Cedar maps int64 to Long and
// float64 to Decimal), so a tool argument must cross the boundary unchanged.
// NaN and infinities have no JSON form and are rejected.
func EncodeValue(v any) (json.RawMessage, error) {
	marked, err := markFloats(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(marked)
}

// DecodeValue decodes a value encoded with EncodeValue. Numbers come back as
// int64 when they are integers in its range and as float64 otherwise.
func DecodeValue(raw json.RawMessage) (any, error) {
	v, err := DecodeData(raw)
	if err != nil {
		return nil, err
	}
	return unmarkNumbers(v), nil
}

// EncodeData encodes a script's data arguments for Start.Data so that the
// engine in the child sees the values it would see in this process. The
// engine turns a whole float64 below 2^53 into an int and keeps any other
// float64 a float, and converts a json.Number by its text; EncodeData writes
// each float64 as the number text that DecodeData and that conversion turn
// into the same value. json.Number values pass through unchanged. NaN and
// infinities have no JSON form and are rejected.
func EncodeData(data map[string]any) (json.RawMessage, error) {
	converted, err := dataNumbers(data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(converted)
}

// dataNumbers returns a copy of v with every float64 replaced as EncodeData
// describes.
func dataNumbers(v any) (any, error) {
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("unsupported number %v", val)
		}
		if val == math.Trunc(val) && math.Abs(val) < 1<<53 {
			return int64(val), nil
		}
		return floatNumber(val), nil
	case []any:
		out := make([]any, len(val))
		for i, e := range val {
			c, err := dataNumbers(e)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, e := range val {
			c, err := dataNumbers(e)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	default:
		return v, nil
	}
}

// floatNumber writes f as JSON number text with a decimal point or an
// exponent, so it never parses as an integer.
func floatNumber(f float64) json.Number {
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return json.Number(s)
}

// DecodeData decodes plain JSON, such as Start.Data, with every number as a
// json.Number.
func DecodeData(raw json.RawMessage) (any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("decode sandbox value: %w", err)
	}
	return v, nil
}

// markFloats returns a copy of v in which every float64 is a json.Number
// whose text has a decimal point or exponent.
func markFloats(v any) (any, error) {
	switch val := v.(type) {
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("unsupported number %v", val)
		}
		return floatNumber(val), nil
	case []any:
		out := make([]any, len(val))
		for i, e := range val {
			m, err := markFloats(e)
			if err != nil {
				return nil, err
			}
			out[i] = m
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, e := range val {
			m, err := markFloats(e)
			if err != nil {
				return nil, err
			}
			out[k] = m
		}
		return out, nil
	default:
		return v, nil
	}
}

// unmarkNumbers replaces, in place, every json.Number in v with an int64 or
// a float64.
func unmarkNumbers(v any) any {
	switch val := v.(type) {
	case json.Number:
		s := val.String()
		if !strings.ContainsAny(s, ".eE") {
			if i, err := val.Int64(); err == nil {
				return i
			}
		}
		// The decoder accepted s as a JSON number, so it parses; one too
		// large for float64 parses to an infinity rather than failing.
		f, _ := strconv.ParseFloat(s, 64)
		return f
	case []any:
		for i, e := range val {
			val[i] = unmarkNumbers(e)
		}
		return val
	case map[string]any:
		for k, e := range val {
			val[k] = unmarkNumbers(e)
		}
		return val
	default:
		return v
	}
}
