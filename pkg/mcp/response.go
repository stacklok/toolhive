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
}

// ParseMCPResponse inspects a response body for a top-level JSON-RPC "error"
// member. The body may be a prefix of a larger response, such as the fixed-size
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
// The function is intentionally lenient: if the body is not a JSON object or
// no "error" object starts within it, it returns HasError=false rather than an
// error.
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
		if key == "error" {
			return parseErrorMember(dec, len(body))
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
