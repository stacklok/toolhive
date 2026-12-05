// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package ratelimit

import "github.com/stacklok/toolhive/pkg/ratelimit/contract"

// Rate-limited JSON-RPC error code and message, aliased from contract.
const (
	CodeRateLimited    = contract.CodeRateLimited
	MessageRateLimited = contract.MessageRateLimited
)

// RateLimitedError is an alias of contract.RateLimitedError.
type RateLimitedError = contract.RateLimitedError
