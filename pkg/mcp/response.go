// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
)

// ParsedMCPResponse contains the result of inspecting a JSON-RPC response
// body for application-level errors. Only the error-related fields are
// extracted; the full result payload is intentionally not captured to avoid
// duplicating the privacy-sensitive IncludeResponseData path.
type ParsedMCPResponse struct {
	// HasError is true when the response body has a top-level "error" member
	// whose value is an object.
	HasError bool
	// ErrorCode is the JSON-RPC error code (e.g., -32603 for internal error).
	ErrorCode int
	// ErrorMessage is the raw error message from the JSON-RPC response.
	ErrorMessage string
	// IsToolError is true when the top-level "result" object has an
	// "isError" member whose value is the boolean true: a failed tool
	// execution reported inside a successful JSON-RPC response, as the MCP
	// spec asks servers to report it.
	IsToolError bool
}

// ParseMCPResponse inspects a response body for a top-level JSON-RPC "error"
// member and for a tool result reporting failure with "result.isError": true.
// The body may be a prefix of a larger response, such as the fixed-size
// buffer the audit middleware keeps: the top-level object is read token by
// token and the walk stops at the "error" member, so a cut later in the body
// does not hide the error.
//
// HasError is set once the "error" key and the opening brace of its object
// have been read. ErrorCode and ErrorMessage are filled in only when they were
// read in full before the end of the body; a value that is cut off, or of the
// wrong type, leaves its zero value while HasError stays true. Keys match
// exactly, the first "error" member wins, and nested "error" keys are ignored.
// An "error" whose value is null or not an object is not a JSON-RPC error, so
// a non-JSON-RPC body such as {"error":false} does not count as one.
//
// IsToolError is set only when the "isError" member of the top-level "result"
// object is read in full as the boolean true. The result object is walked
// token by token, so an "isError" nested inside the result (for example in
// structured content) or appearing inside a text value does not count, and
// an "isError" that falls beyond the end of a truncated prefix is not seen.
//
// The function is intentionally lenient: if the body is not a JSON object or
// neither an "error" object nor a result "isError" starts within it, it
// returns HasError=false and IsToolError=false rather than an error.
func ParseMCPResponse(body []byte) *ParsedMCPResponse {
	// Reject anything that is not an object before building a decoder; the
	// audit middleware calls this for every successful response.
	body = bytes.TrimLeft(body, " \t\r\n")
	if len(body) == 0 || body[0] != '{' {
		return &ParsedMCPResponse{}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if _, err := dec.Token(); err != nil {
		return &ParsedMCPResponse{}
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return &ParsedMCPResponse{}
		}
		switch key {
		case "error":
			return parseErrorMember(dec, len(body))
		case "result":
			if parseResultMember(dec) {
				return &ParsedMCPResponse{IsToolError: true}
			}
			// A result without isError does not end the walk: a later
			// top-level "error" member still counts.
			continue
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return &ParsedMCPResponse{}
		}
	}
	return &ParsedMCPResponse{}
}

// parseErrorMember reads the value of a top-level "error" member. dec must be
// positioned just after the "error" key, and bodyLen is the length of the
// input dec reads from.
func parseErrorMember(dec *json.Decoder, bodyLen int) *ParsedMCPResponse {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		// The value was cut off before its opening brace, or it is null or
		// not an object; none of these is a JSON-RPC error.
		return &ParsedMCPResponse{}
	}
	parsed := &ParsedMCPResponse{HasError: true}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return parsed
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return parsed
		}
		switch key {
		case "code":
			// The decoder accepts a number that ends at the end of the input,
			// so a code cut off mid-digits would decode to a shorter number.
			// Only trust it when more input follows. A non-integer code is
			// ignored and leaves ErrorCode at zero.
			if dec.InputOffset() < int64(bodyLen) {
				_ = json.Unmarshal(value, &parsed.ErrorCode)
			}
		case "message":
			// A string is complete once it decodes. A non-string message is
			// ignored and leaves ErrorMessage empty.
			_ = json.Unmarshal(value, &parsed.ErrorMessage)
		}
	}
	return parsed
}

// parseResultMember reads the value of a top-level "result" member and
// reports whether it is an object whose "isError" member is the boolean
// true. dec must be positioned just after the "result" key. The first
// "isError" member wins; a value that is cut off or not a boolean is not a
// tool error. On return the decoder is positioned after the result value,
// or wherever a truncated body ran out.
func parseResultMember(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if tok != json.Delim('{') {
		// A non-object result cannot carry isError; skip the rest of it so
		// the caller can keep walking the top-level object.
		_ = skipValue(dec, tok)
		return false
	}
	seenIsError := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		if key == "isError" && !seenIsError {
			seenIsError = true
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return false
			}
			var isError bool
			if err := json.Unmarshal(value, &isError); err == nil && isError {
				return true
			}
			continue
		}
		if err := skipNextValue(dec); err != nil {
			return false
		}
	}
	// Consume the closing brace so the caller can keep walking.
	_, _ = dec.Token()
	return false
}

// skipNextValue reads and discards one JSON value from dec.
func skipNextValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return skipValue(dec, tok)
}

// skipValue discards the rest of a JSON value whose first token has already
// been read. It walks token by token rather than decoding a RawMessage so a
// large nested value (such as a tool result's content array) is not copied.
func skipValue(dec *json.Decoder, first json.Token) error {
	delim, ok := first.(json.Delim)
	if !ok || (delim != '{' && delim != '[') {
		return nil
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}
