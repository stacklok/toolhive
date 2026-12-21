// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package codemode

import (
	"encoding/json"
	"errors"
	"fmt"

	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
)

// errAmbiguousArgumentNames rejects tool arguments with two member names in one
// object that a decoder may read as one, such as "Path" and "path", or with a
// member name that contains U+0000 (see mcpparser.HasAmbiguousJSONMembers). The
// message names no member, matching the generic rejection on the HTTP path.
var errAmbiguousArgumentNames = errors.New(
	"tool arguments contain ambiguous or invalid member names")

// normalizeArguments returns the arguments a script passed to a tool as a
// tools/call request over HTTP would deliver them, so authorization evaluates,
// and the backend receives, the same value a client sending them as JSON would
// produce. It encodes args as JSON and decodes the result the way the MCP
// parser decodes request params: every number becomes a float64 (an integer
// from the script would otherwise reach Cedar as a Long, which never equals the
// decimal a policy compares a JSON number with), and nested values become
// map[string]any and []any.
//
// It rejects member names in one object that a decoder may read as one, and
// member names that contain U+0000, with the checker the HTTP parser uses (Cedar would read one of them, and a
// backend that matches names case-insensitively could act on the other), and
// values that have no JSON form, such as NaN. Encoding replaces invalid UTF-8
// with U+FFFD, so authorization and the backend get the same replaced text. Two
// names in one object that both become the same text are rejected here as
// duplicates only when the script runs in this process. In the sandbox the
// child encodes the arguments the same way before sending them, the parent's
// decoding keeps the member encoded last, and args arrives with one name, whose
// value authorization and the backend both get. args is not modified; a nil
// args stays nil.
func normalizeArguments(args map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("tool arguments cannot be encoded as JSON: %w", err)
	}
	if mcpparser.HasAmbiguousJSONMembers(raw) {
		return nil, errAmbiguousArgumentNames
	}
	var normalized map[string]any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		// raw was just encoded from a map with finite numbers, so this does
		// not happen; fail the call rather than forward unchecked arguments.
		return nil, fmt.Errorf("tool arguments cannot be decoded as JSON: %w", err)
	}
	return normalized, nil
}
