// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the rate limiter contract that enforcement
// adapters use, without the Redis-backed limiter in pkg/ratelimit.
package contract

import (
	"context"
	"time"

	"github.com/stacklok/toolhive/pkg/auth"
)

// Limiter checks rate limits for an MCP server.
type Limiter interface {
	// Allow checks whether a request is permitted.
	// toolName is the MCP tool being called (empty for non-tool requests).
	// userID is the authenticated user (empty for unauthenticated requests).
	Allow(ctx context.Context, toolName, userID string) (*Decision, error)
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

// Allow checks whether identity may call toolName through limiter. When the
// built-in limiter returns an infrastructure error, Allow records fail-open
// observability before preserving the error for the HTTP or vMCP adapter to log
// and apply its existing fail-open behavior.
func Allow(ctx context.Context, limiter Limiter, identity *auth.Identity, toolName string) error {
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

	decision, err := limiter.Allow(ctx, toolName, userID)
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
