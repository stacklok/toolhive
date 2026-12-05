// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// errParentGone is returned to a call the parent can no longer answer.
var errParentGone = errors.New("script sandbox lost its connection to the server")

// Client makes tool calls from the child through the parent. Run must be
// running for a call to get its reply.
type Client struct {
	conn *Conn
	mu   sync.Mutex
	next uint64
	// pending holds a channel for each call waiting for its reply; nil once
	// the connection is gone.
	pending map[uint64]chan *Reply
}

// NewClient returns a Client that talks to the parent over conn.
func NewClient(conn *Conn) *Client {
	return &Client{conn: conn, pending: make(map[uint64]chan *Reply)}
}

// Run reads the parent's replies and hands each to the call waiting for it,
// until the connection fails or the parent closes it. It then fails every
// waiting call and calls onClose, so the script can stop.
func (c *Client) Run(onClose func()) {
	defer onClose()
	defer c.closeAll()
	for {
		msg, err := c.conn.Receive()
		if err != nil || msg.Reply == nil {
			return
		}
		c.mu.Lock()
		ch := c.pending[msg.Reply.ID]
		delete(c.pending, msg.Reply.ID)
		c.mu.Unlock()
		// A call that gave up at its deadline no longer waits for its reply.
		if ch != nil {
			ch <- msg.Reply
		}
	}
}

func (c *Client) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ch := range c.pending {
		close(ch)
	}
	c.pending = nil
}

// Call asks the parent to call the tool name with args, and returns the
// JSON-encoded mcp.CallToolResult it replies with.
func (c *Client) Call(ctx context.Context, name string, args map[string]any) (json.RawMessage, error) {
	encoded, err := EncodeValue(args)
	if err != nil {
		return nil, fmt.Errorf("encode arguments: %w", err)
	}

	ch := make(chan *Reply, 1)
	c.mu.Lock()
	if c.pending == nil {
		c.mu.Unlock()
		return nil, errParentGone
	}
	c.next++
	id := c.next
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.conn.Send(&Message{Call: &Call{ID: id, Name: name, Arguments: encoded}}); err != nil {
		c.forget(id)
		if errors.Is(err, ErrMessageTooLarge) {
			return nil, fmt.Errorf("tool arguments are larger than %d MiB", MaxMessageBytes>>20)
		}
		return nil, errParentGone
	}

	select {
	case reply, ok := <-ch:
		if !ok {
			return nil, errParentGone
		}
		if reply.Error != "" {
			return nil, errors.New(reply.Error)
		}
		return reply.Result, nil
	case <-ctx.Done():
		c.forget(id)
		return nil, ctx.Err()
	}
}

func (c *Client) forget(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil {
		delete(c.pending, id)
	}
}
