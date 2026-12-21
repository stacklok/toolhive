// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package logtest captures slog output in tests.
package logtest

import (
	"context"
	"log/slog"
	"sync"
	"testing"
)

// Logs records slog output for assertions.
type Logs struct {
	mu      sync.Mutex
	records []slog.Record
}

// Enabled reports that every level is recorded.
func (*Logs) Enabled(context.Context, slog.Level) bool { return true }

// WithAttrs returns c unchanged.
func (c *Logs) WithAttrs([]slog.Attr) slog.Handler { return c }

// WithGroup returns c unchanged.
func (c *Logs) WithGroup(string) slog.Handler { return c }

// Handle records r.
func (c *Logs) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, r)
	return nil
}

// RecordsAt returns the attributes of every record at the given level.
func (c *Logs) RecordsAt(level slog.Level) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, r := range c.records {
		if r.Level != level {
			continue
		}
		attrs := map[string]any{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.Any()
			return true
		})
		out = append(out, attrs)
	}
	return out
}

// WarnsFor returns the attributes of every WARN record keyed on clientID.
func (c *Logs) WarnsFor(clientID string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, r := range c.records {
		attrs := map[string]any{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.Any()
			return true
		})
		if r.Level == slog.LevelWarn && attrs["client_id"] == clientID {
			out = append(out, attrs)
		}
	}
	return out
}

// Capture swaps slog's global default for a recorder until the test ends.
// Tests using it must not call t.Parallel, since the default is process-wide.
func Capture(t *testing.T) *Logs {
	t.Helper()
	prev := slog.Default()
	logs := &Logs{}
	slog.SetDefault(slog.New(logs))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return logs
}

// AttrsFor returns the attributes of every captured record of the given level and message.
func (c *Logs) AttrsFor(level slog.Level, msg string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, r := range c.records {
		if r.Level != level || r.Message != msg {
			continue
		}
		attrs := map[string]any{}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value.Any()
			return true
		})
		out = append(out, attrs)
	}
	return out
}

// LogCount returns how many records of the given level and message were captured.
func (c *Logs) LogCount(level slog.Level, msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.records {
		if r.Level == level && r.Message == msg {
			n++
		}
	}
	return n
}
