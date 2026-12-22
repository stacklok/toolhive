// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the rate limiter contract that enforcement
// adapters use, without the Redis-backed limiter in pkg/ratelimit.
package contract

import (
	"context"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/auth"
)

// Limiter checks rate limits for an MCP server.
type Limiter interface {
	// Allow checks whether a request is permitted.
	// key names what the request is limited as. Callers MUST build it with the
	// package's key builders, never pass a raw name: use Allow for a tool,
	// which keys it with toolKey, and AllowKey with EventKey for an event.
	// Implementations read it back with ToolNameFromKey.
	// userID is the authenticated user (empty for unauthenticated requests).
	Allow(ctx context.Context, key, userID string) (*Decision, error)
}

// Limiter keys.
//
// Tools and MCP Events share the key argument of Limiter.Allow, and both kinds
// of name are client-controlled strings with no reserved characters, so the
// kind is encoded in the key with prefixes:
//
//   - an event is "event:" + name;
//   - a tool whose name starts with "event:" or "tool:" is "tool:" + name;
//   - any other tool is its name unchanged.
//
// The encoding is injective: a key that starts with "event:" is always an
// event, one that starts with "tool:" is always an escaped tool, and anything
// else is a tool as-is. A tool literally named "event:x" is keyed
// "tool:event:x", so it never reads back as the event "x", and a tool named
// "tool:x" is keyed "tool:tool:x", so it never reads back as the tool "x".
// Ordinary tool names keep the key they had before events were limited.
//
// The key is internal to the limiter: per-tool Redis buckets are named after
// the decoded tool name, so every tool keeps the Redis key it had before.
const (
	eventKeyPrefix = "event:"
	toolKeyPrefix  = "tool:"
)

// EventKey returns the limiter key for a request that receives the MCP event
// type name (events/poll, events/stream, events/subscribe).
func EventKey(name string) string {
	return eventKeyPrefix + name
}

// IsEventKey reports whether key was built by EventKey.
func IsEventKey(key string) bool {
	return strings.HasPrefix(key, eventKeyPrefix)
}

// ToolNameFromKey returns the tool name a tool key stands for, and false with
// an empty name for a key of any other kind, such as an event, or for a key
// toolKey never builds: "tool:" followed by a name without a reserved prefix.
// Per-tool rules must match only on the name it returns.
func ToolNameFromKey(key string) (string, bool) {
	if strings.HasPrefix(key, eventKeyPrefix) {
		return "", false
	}
	if name, escaped := strings.CutPrefix(key, toolKeyPrefix); escaped {
		if !hasReservedPrefix(name) {
			return "", false
		}
		return name, true
	}
	return key, true
}

// FailOpenObserver records the policy decision made by production enforcement
// adapters after the built-in limiter returns an infrastructure error.
type FailOpenObserver interface {
	RecordFailOpen(context.Context)
}

// Decision holds the result of a rate limit check.
type Decision struct {
	// Allowed is true when the request may proceed.
	Allowed bool

	// RetryAfter is populated when Allowed is false.
	// It indicates the minimum wait before the next request may succeed.
	RetryAfter time.Duration
}

// Allow checks whether identity may call toolName through limiter; see
// AllowKey.
func Allow(ctx context.Context, limiter Limiter, identity *auth.Identity, toolName string) error {
	return AllowKey(ctx, limiter, identity, toolKey(toolName))
}

// AllowKey checks whether identity may make the request named by key (see
// Limiter.Allow) through limiter. When the built-in limiter returns an
// infrastructure error, AllowKey records fail-open observability before
// preserving the error for the HTTP or vMCP adapter to log and apply its
// existing fail-open behavior.
func AllowKey(ctx context.Context, limiter Limiter, identity *auth.Identity, key string) error {
	if limiter == nil {
		return nil
	}

	// When no identity is present (unauthenticated), userID stays empty and
	// per-user buckets are skipped — only shared limits apply. CEL validation
	// ensures perUser rate limits require auth to be enabled.
	var userID string
	if identity != nil {
		userID = identity.Subject
	}

	decision, err := limiter.Allow(ctx, key, userID)
	if err != nil {
		if observer, ok := limiter.(FailOpenObserver); ok {
			observer.RecordFailOpen(ctx)
		}
		return err
	}
	if !decision.Allowed {
		return &RateLimitedError{RetryAfter: decision.RetryAfter}
	}
	return nil
}

// toolKey returns the limiter key for a call to the tool name.
func toolKey(name string) string {
	if hasReservedPrefix(name) {
		return toolKeyPrefix + name
	}
	return name
}

// hasReservedPrefix reports whether s starts with a prefix the key encoding
// reserves.
func hasReservedPrefix(s string) bool {
	return strings.HasPrefix(s, eventKeyPrefix) || strings.HasPrefix(s, toolKeyPrefix)
}
