// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"golang.org/x/exp/jsonrpc2"
)

// DecodeMessage admits and decodes a single, unambiguous MCP JSON-RPC envelope,
// independently of HTTP headers. IDs must be strings or signed int64 JSON integers
// and are preserved exactly. Duplicate or case-fold-colliding object keys are
// rejected recursively, including in params, results, errors and extensions.
// Unknown extension members are allowed; aliases of reserved members are not.
// Request and notification params that do not decode as an object (e.g. a number
// outside float64 range) are rejected.
// Result values retain all accepted JSON shapes; no result-object schema is imposed.
// Only requests and notifications should be published as ParsedMCPRequest.
//
// Invalid JSON, including text that is not well-formed UTF-8, returns
// jsonrpc2.ErrParse; valid batches return *BatchUnsupportedError;
// invalid envelopes, ambiguous members and unsupported IDs return a CodedError
// with CodeInvalidRequest. A leading UTF-8 BOM and JSON whitespace are accepted.
// A rejected message is logged as a warning; decodeMessage reads one without.
func DecodeMessage(body []byte) (jsonrpc2.Message, error) {
	msg, _, err := decodeMessageWithParams(body)
	return msg, err
}

func decodeMessageWithParams(body []byte) (jsonrpc2.Message, map[string]any, error) {
	msg, params, err := decodeClientMessage(body)
	if err != nil {
		slog.Warn("rejected invalid MCP JSON-RPC message", "reason", messageRejectionReason(err))
	}
	return msg, params, err
}

// decodeClientMessage is decodeMessageWithoutWarning with the checks that
// apply only to what a client sends: an envelope or params member that a
// lenient backend decoder may read as one ToolHive reads by its exact name
// (see MemberNameAliases and paramsMemberAlias). Messages from the backend
// are read with the case-only envelope check, so that a backend notification
// or response that spells an unread member oddly is not refused.
func decodeClientMessage(body []byte) (jsonrpc2.Message, map[string]any, error) {
	msg, params, err := decodeMessageParts(body, true)
	if err != nil {
		return nil, nil, err
	}
	if request, ok := msg.(*jsonrpc2.Request); ok && paramsMemberAlias(params) {
		return nil, nil, newAmbiguousParams(request.ID)
	}
	return msg, params, nil
}

// decodeMessage is DecodeMessage without the warning and without the
// client-only alias checks that DecodeMessage runs (see decodeClientMessage),
// for a caller that reads a message from the backend rather than rejects it:
// the tool filter reads the id of the request the backend answers, and of an
// event it withholds for what its result holds (see requestID and
// withheldEventID).
func decodeMessage(body []byte) (jsonrpc2.Message, error) {
	msg, _, err := decodeMessageWithoutWarning(body)
	return msg, err
}

func decodeMessageWithoutWarning(body []byte) (jsonrpc2.Message, map[string]any, error) {
	return decodeMessageParts(body, false)
}

// envelopeMembers are the JSON-RPC envelope members.
var envelopeMembers = []string{"jsonrpc", "id", "method", "params", "result", "error"}

// decodeMessageParts decodes body. With strictEnvelope, it refuses an envelope
// member that aliases a JSON-RPC member (see MemberNameAliases) rather than
// only one in another letter case, before params are decoded, so that such a
// message is refused as a whole and its id is not echoed.
func decodeMessageParts(body []byte, strictEnvelope bool) (jsonrpc2.Message, map[string]any, error) {
	body = bytes.Trim(bytes.TrimPrefix(body, UTF8BOM), " \t\r\n")
	// json.Valid accepts ill-formed UTF-8, which every decode below reads as
	// U+FFFD while the original bytes are forwarded. A backend whose parser
	// decodes an overlong form reads "n\xC1\xA1me" as a second "name" that
	// the duplicate-member check and authorization never saw.
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, nil, jsonrpc2.ErrParse
	}
	if IsBatchRequest(body) {
		return nil, nil, &BatchUnsupportedError{}
	}
	envelopeCheck := reservedMemberCaseVariant
	if strictEnvelope {
		envelopeCheck = reservedMemberAlias
	}
	var envelope map[string]json.RawMessage
	if body[0] != '{' || json.Unmarshal(body, &envelope) != nil ||
		HasAmbiguousJSONMembers(body) || envelopeCheck(envelope, envelopeMembers...) {
		return nil, nil, ambiguousRequest
	}
	if !validMessageEnvelope(envelope) {
		return nil, nil, ambiguousRequest
	}
	id, err := decodeMessageID(envelope["id"])
	if err != nil {
		return nil, nil, err
	}
	var params map[string]any
	if _, isRequest := envelope["method"]; isRequest {
		params, err = decodeParams(envelope["params"])
		if err != nil {
			return nil, nil, newUndecodableParams(id)
		}
	}
	msg, err := decodeWithExactID(body, envelope, id)
	if err != nil {
		return nil, nil, err
	}
	return msg, params, nil
}

// decodeWithExactID decodes an admitted envelope, preserving id exactly.
func decodeWithExactID(body []byte, envelope map[string]json.RawMessage, id jsonrpc2.ID) (jsonrpc2.Message, error) {
	// MCP permits an error response without an ID. The decoder requires one;
	// supply it only for decoding and restore the absent ID below.
	if envelope["error"] != nil && !id.IsValid() {
		body = append([]byte(`{"id":0,`), body[1:]...)
	}
	msg, err := jsonrpc2.DecodeMessage(body)
	if err != nil {
		return nil, ambiguousRequest
	}
	// DecodeMessage rounds numeric IDs through float64. Restore the exact ID.
	switch message := msg.(type) {
	case *jsonrpc2.Request:
		message.ID = id
	case *jsonrpc2.Response:
		message.ID = id
	}
	return msg, nil
}

func messageRejectionReason(err error) string {
	var batch *BatchUnsupportedError
	var undecodable *undecodableParamsError
	switch {
	case errors.Is(err, jsonrpc2.ErrParse):
		return "parse"
	case errors.As(err, &batch):
		return "batch"
	case errors.As(err, &undecodable):
		return undecodable.reason
	default:
		return "invalid_request"
	}
}

// undecodableParamsError rejects a request whose envelope is otherwise valid
// but whose params do not decode, or do not decode unambiguously (see
// paramsMemberAlias). Only then is the request ID unambiguous, so
// it is carried to let the client correlate the error. Error is fixed so no
// request content is reflected. reason is the logged rejection reason.
type undecodableParamsError struct {
	id     any
	reason string
}

// newUndecodableParams rejects params that do not decode. It carries id only
// when it is valid (a notification has none).
func newUndecodableParams(id jsonrpc2.ID) *undecodableParamsError {
	return newParamsError(id, "undecodable_params")
}

// newAmbiguousParams rejects params that decode but have a member that
// aliases one the parser reads (see paramsMemberAlias), with the same wire
// error as newUndecodableParams.
func newAmbiguousParams(id jsonrpc2.ID) *undecodableParamsError {
	return newParamsError(id, "ambiguous_params")
}

func newParamsError(id jsonrpc2.ID, reason string) *undecodableParamsError {
	if !id.IsValid() {
		return &undecodableParamsError{reason: reason}
	}
	return &undecodableParamsError{id: id.Raw(), reason: reason}
}

func (*undecodableParamsError) Error() string { return "Invalid Request" }

// Code implements CodedError.
func (*undecodableParamsError) Code() int64 { return CodeInvalidRequest }

// Data implements CodedError.
func (*undecodableParamsError) Data() map[string]any { return nil }

// RequestID returns the decoded request ID (string or int64), or nil.
func (e *undecodableParamsError) RequestID() any { return e.id }

// writeBodyReadError never exposes reader-provided errors to clients or logs.
func writeBodyReadError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		slog.Warn("rejected unreadable MCP request body", "reason", "body_too_large")
		http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
		return
	}
	slog.Warn("rejected unreadable MCP request body", "reason", "read_error")
	WriteClassificationError(w, nil, ambiguousRequest)
}

func decodeMessageID(raw json.RawMessage) (jsonrpc2.ID, error) {
	if raw == nil {
		return jsonrpc2.ID{}, nil
	}
	if raw[0] == '"' {
		var id string
		if json.Unmarshal(raw, &id) == nil {
			return jsonrpc2.StringID(id), nil
		}
	} else {
		var id int64
		if json.Unmarshal(raw, &id) == nil && string(raw) != "null" {
			return jsonrpc2.Int64ID(id), nil
		}
	}
	return jsonrpc2.ID{}, ambiguousRequest
}

func validMessageEnvelope(envelope map[string]json.RawMessage) bool {
	var version string
	if json.Unmarshal(envelope["jsonrpc"], &version) != nil || version != "2.0" {
		return false
	}
	if method, request := envelope["method"]; request {
		var name string
		params := envelope["params"]
		return json.Unmarshal(method, &name) == nil && name != "" &&
			envelope["result"] == nil && envelope["error"] == nil && (params == nil || params[0] == '{')
	}
	return validResponseEnvelope(envelope)
}

// decodeParams builds the map used by the parser during admission. Nil params
// decode to a nil map. Syntactically valid numbers outside float64 range are
// rejected because authorizers only consume float64 numeric arguments.
func decodeParams(params json.RawMessage) (map[string]any, error) {
	if params == nil {
		return nil, nil
	}
	var m map[string]any
	if err := json.Unmarshal(params, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func validResponseEnvelope(envelope map[string]json.RawMessage) bool {
	result, rpcError := envelope["result"], envelope["error"]
	if envelope["params"] != nil || (result == nil) == (rpcError == nil) {
		return false
	}
	if rpcError != nil {
		return validMessageError(rpcError)
	}
	return envelope["id"] != nil
}

func validMessageError(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if raw[0] != '{' || json.Unmarshal(raw, &fields) != nil || reservedMemberCaseVariant(fields, "code", "message", "data") {
		return false
	}
	var code int64
	var message string
	return fields["code"] != nil && string(fields["code"]) != "null" && json.Unmarshal(fields["code"], &code) == nil &&
		fields["message"] != nil && string(fields["message"]) != "null" && json.Unmarshal(fields["message"], &message) == nil
}

// reservedMemberCaseVariant reports whether fields has a member that matches
// one of reserved only when letter case is ignored, which a case-insensitive
// decoder would read as that member. It is the check applied to every
// message, including what the backend sends; reservedMemberAlias is the
// stricter one applied to client requests.
func reservedMemberCaseVariant(fields map[string]json.RawMessage, reserved ...string) bool {
	for key := range fields {
		for _, name := range reserved {
			if key != name && strings.EqualFold(key, name) {
				return true
			}
		}
	}
	return false
}

// reservedMemberAlias reports whether fields has a member that is not spelled
// as one of reserved but that a lenient decoder may read as one of them (see
// MemberNameAliases).
func reservedMemberAlias(fields map[string]json.RawMessage, reserved ...string) bool {
	for key := range fields {
		for _, name := range reserved {
			if MemberNameAliases(key, name) {
				return true
			}
		}
	}
	return false
}

// paramsMemberAlias reports whether request params, or an object in them that
// the parser reads into, has a member that aliases one the parser reads (see
// paramsMembersRead). The parser reads only the exact spelling, so such a
// member would reach a lenient backend decoder without having been read for
// authorization: a lone "Arguments" would leave the policy with no arguments.
func paramsMemberAlias(params map[string]any) bool {
	if paramsMemberNames.aliasedIn(params) {
		return true
	}
	for member, nested := range paramsNestedMemberNames {
		if object, ok := params[member].(map[string]any); ok && nested.aliasedIn(object) {
			return true
		}
	}
	prefs, _ := params["modelPreferences"].(map[string]any)
	hints, _ := prefs["hints"].([]any)
	for _, element := range hints {
		if hint, ok := element.(map[string]any); ok && paramsHintMemberNames.aliasedIn(hint) {
			return true
		}
	}
	return false
}
