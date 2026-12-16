// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package authz provides authorization utilities for MCP servers.
package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"

	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer"
	"github.com/stacklok/toolhive/pkg/vmcp/session/optimizerdec"
)

var errBug = errors.New("there's a bug")

// ResponseFilteringWriter wraps an http.ResponseWriter to intercept and filter responses
type ResponseFilteringWriter struct {
	http.ResponseWriter
	authorizer       authorizers.Authorizer
	request          *http.Request
	method           string
	buffer           *bytes.Buffer
	statusCode       int
	annotationCache  toolsListRecorder
	passThroughTools map[string]struct{}
	// contentEncoding latches the backend's Content-Encoding value the first
	// time WriteHeader or Write observes one, so FlushAndFilter judges the
	// encoding the body was written with even if the shared header map changes
	// afterwards. Empty means the backend declared no encoding.
	contentEncoding string
	// streamWarn makes errorResponseBody log at WARN instead of ERROR. Only the
	// GET event-stream writer sets it: a stream error is caused by upstream
	// content, not by a server fault, and the POST path keeps its ERROR level.
	streamWarn bool
	// selectMethod, set only by the event-stream writer, names the list filter for a
	// clean response from its result shape when method is "". Nil on the POST path.
	selectMethod func(result json.RawMessage) (string, error)
	// findToolByShape, set only by the event-stream writer, marks a find_tool answer
	// recognized by the shape of its result rather than by the request it answers.
	// Any tool's output can take that shape, so such an answer is filtered but does
	// not write the annotation cache. The POST path knows the request was a call to
	// find_tool and leaves it false.
	findToolByShape bool
}

// toolsListRecorder records the hints of the tools in a tools list answer.
// *AnnotationCache implements it, as does the middleware's per-session recorder.
type toolsListRecorder interface {
	SetFromToolsList(tools []mcp.Tool)
}

// responseMethod returns the list filter for a clean response. A writer with a fixed
// method answers that method. A writer without one asks selectMethod, so the shape
// rules are supplied by the caller that set it and applied in one place.
func (rfw *ResponseFilteringWriter) responseMethod(response *jsonrpc2.Response) (string, error) {
	if rfw.method != "" || rfw.selectMethod == nil {
		return rfw.method, nil
	}
	return rfw.selectMethod(response.Result)
}

// NewResponseFilteringWriter creates a new response filtering writer.
// The annotationCache parameter is optional; pass nil to disable annotation caching.
// It records the hints of a tools list answer, and must hold the hints of the MCP
// session r belongs to (see AnnotationCache). *AnnotationCache satisfies it.
// The passThroughTools parameter is optional; tools whose names appear in this set
// bypass policy filtering because authorization is enforced elsewhere (e.g., inside
// the optimizer decorator for find_tool/call_tool).
func NewResponseFilteringWriter(
	w http.ResponseWriter, authorizer authorizers.Authorizer, r *http.Request, method string,
	annotationCache toolsListRecorder, passThroughTools map[string]struct{},
) *ResponseFilteringWriter {
	return &ResponseFilteringWriter{
		ResponseWriter:   w,
		authorizer:       authorizer,
		request:          r,
		method:           method,
		buffer:           &bytes.Buffer{},
		statusCode:       http.StatusOK,
		annotationCache:  annotationCache,
		passThroughTools: passThroughTools,
	}
}

// Write captures the response body for filtering
func (rfw *ResponseFilteringWriter) Write(data []byte) (int, error) {
	// A handler may call Write without WriteHeader, which Go treats as an
	// implicit 200, so the encoding must be observed here too.
	rfw.recordContentEncoding()
	return rfw.buffer.Write(data)
}

// WriteHeader captures the status code
func (rfw *ResponseFilteringWriter) WriteHeader(statusCode int) {
	rfw.statusCode = statusCode
	rfw.recordContentEncoding()
}

// FlushAndFilter processes the captured response and applies filtering if needed.
// Returns an error if filtering or writing fails.
func (rfw *ResponseFilteringWriter) FlushAndFilter() error {
	// Check if this response needs filtering
	if !requiresResponseFiltering(rfw.method) {
		rfw.ResponseWriter.WriteHeader(rfw.statusCode)
		_, err := rfw.ResponseWriter.Write(rfw.buffer.Bytes()) //nolint:gosec // G705 - JSON-RPC response, not rendered as HTML
		return err
	}

	rawResponse := rfw.buffer.Bytes()

	// A body still carrying a Content-Encoding is opaque to every decode and
	// sniff below, which would pass it through unfiltered whatever its status.
	// Callers withhold the client's Accept-Encoding from the backend so Go's
	// transport decodes gzip itself, but a backend can compress unprompted, or
	// with a coding the transport does not decode. Decide here, before the
	// entity headers that name the coding are dropped below. An empty body has
	// nothing to filter and takes the empty-response path.
	rejectEncoded := rfw.isContentEncoded() && len(rawResponse) > 0

	// Every path below commits the head after the backend has finished, and
	// may write other bytes than the backend sent: filtering rewrites the body,
	// an error may replace it, and a leading BOM is stripped even from a body
	// passed through. The backend's entity headers (Content-Length, ETag,
	// Last-Modified, digests, and the like) describe its bytes, so they are
	// dropped once here and net/http frames what is written. The backend's
	// trailers describe its bytes too, so they are dropped as well. The cache
	// policy is applied after both, so a trailer naming Cache-Control cannot
	// remove it. Content-Type is kept: it labels the pass-through paths, and the
	// paths that write JSON in place of the backend's body relabel it.
	rfw.dropBackendTrailers()
	mcpparser.DeleteEntityHeaders(rfw.Header())
	rfw.applyResponseCachePolicy()

	// Fail closed rather than forward bytes that cannot be filtered. Flush
	// commits nothing for a filtered method, so the rejection's status and
	// headers are set before the only commit.
	if rejectEncoded {
		return rfw.rejectEncodedResponse()
	}

	// A client strips a leading BOM per the WHATWG UTF-8 decode algorithm
	// before parsing, so strip it here too. Otherwise a BOM-prefixed list
	// response fails every decode and sniff below (Go's encoding/json treats
	// EF BB BF as a syntax error, not whitespace) and passes through
	// unfiltered. This mirrors the SSE-path fix in processSSEResponse, and
	// doing it once here covers the JSON decode path as well as both the
	// JSON and SSE smuggled-result sniffs in the default branch below.
	rawResponse = bytes.TrimPrefix(rawResponse, mcpparser.UTF8BOM)

	// Skip filtering for empty responses (common in SSE scenarios where actual data comes via SSE stream)
	if len(rawResponse) == 0 {
		rfw.ResponseWriter.WriteHeader(rfw.statusCode)
		_, err := rfw.ResponseWriter.Write(rawResponse) //nolint:gosec // G705 - JSON-RPC response, not rendered as HTML
		return err
	}

	// Media type names are case-insensitive and parameters may be preceded by
	// whitespace (RFC 9110 section 8.3.1), so normalize before matching.
	// Without this, "Application/JSON" or "application/json ; charset=utf-8"
	// -- both valid labels for a JSON body that clients happily parse -- would
	// fall through to the default branch and skip filtering entirely.
	contentType := rfw.ResponseWriter.Header().Get("Content-Type")
	mimeType := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))

	switch mimeType {
	case "application/json":
		return rfw.processJSONResponse(rawResponse)
	case "text/event-stream":
		return rfw.processSSEResponse(rawResponse)
	default:
		// A response to a method whose result must be filtered,
		// yet labeled with neither MCP-supported media type. That could be an
		// accident, or a backend deliberately mislabeling the response to
		// smuggle an unfiltered list past the filter -- the same
		// disguised-result concern as #5257, handled for the tool filter in
		// pkg/mcp/tool_filter.go's processUnrecognizedMimeType. Sniff the
		// body under both supported shapes and, when it carries a JSON-RPC
		// result, process it exactly as if it had been labeled correctly
		// (which filters clean frames and fails closed on dirty ones). Only a
		// body carrying no result under either shape passes through.
		action := classifyUnlabeledBody(rawResponse)
		switch action {
		case sniffFilterJSON, sniffRejectJSON:
			slog.Warn("response with unrecognized media type carries a JSON-RPC result; filtering as JSON",
				"method", rfw.method, "contentType", contentType)
			// processJSONResponse answers either route with a filtered Response or
			// an error, never the backend's bytes, so the head must describe JSON.
			rfw.relabelAsJSON()
			return rfw.processJSONResponse(rawResponse)
		case sniffFilterSSE:
			slog.Warn("response with unrecognized media type carries a JSON-RPC result; filtering as SSE",
				"method", rfw.method, "contentType", contentType)
			return rfw.processSSEResponse(rawResponse)
		case sniffRejectNamed:
			slog.Warn("response with unrecognized media type names a result that could not be decoded; dropping",
				"method", rfw.method, "contentType", contentType)
			// Answer with the request id. If none is on the request, use the body's own id.
			id := rfw.requestID()
			if id == (jsonrpc2.ID{}) {
				id = topLevelID(rawResponse)
			}
			return rfw.writeErrorResponse(id,
				errors.New("dropped a frame carrying a result outside a clean Response"))
		case sniffPassThrough:
			// Falls through to the unchanged write below.
		}
		rfw.ResponseWriter.WriteHeader(rfw.statusCode)
		_, err := rfw.ResponseWriter.Write(rawResponse)
		return err
	}
}

// recordContentEncoding latches the backend's Content-Encoding value. It never
// clears the latch: later header rewrites must not hide an encoding already seen.
func (rfw *ResponseFilteringWriter) recordContentEncoding() {
	if rfw.contentEncoding == "" && mcpparser.HasContentEncoding(rfw.Header()) {
		rfw.contentEncoding = strings.Join(rfw.Header().Values("Content-Encoding"), ", ")
	}
}

// isContentEncoded reports whether the backend declared a content coding other
// than identity for the body, as latched by Write and WriteHeader. It latches
// once more in case the handler set the header without calling either.
func (rfw *ResponseFilteringWriter) isContentEncoded() bool {
	rfw.recordContentEncoding()
	return rfw.contentEncoding != ""
}

// rejectEncodedResponse answers a content-encoded body, which the filter cannot
// read, with the generic JSON-RPC error carrying the request id, served as
// application/json. A body of any status can carry a list, so every encoded body
// is replaced. The status is kept unless it is 2xx: a non-2xx, such as a 404 from
// a backend whose session expired, still gives the client the signal it needs to
// start a new session, while a 2xx becomes a 500 because the request did not
// succeed. FlushAndFilter has already dropped the backend's entity headers,
// Content-Encoding among them, and calls this before committing the head.
func (rfw *ResponseFilteringWriter) rejectEncodedResponse() error {
	slog.Warn("dropping content-encoded response to a filtered method; its body cannot be filtered",
		"method", rfw.method, "contentEncoding", truncateForLog(rfw.contentEncoding),
		"backendStatus", rfw.statusCode)
	status := func() int {
		if rfw.statusCode >= http.StatusOK && rfw.statusCode < http.StatusMultipleChoices {
			return http.StatusInternalServerError
		}
		return rfw.statusCode
	}()
	rfw.relabelAsJSON()
	rfw.ResponseWriter.WriteHeader(status)
	// The reason is logged above, so encodeErrorBody does not log it again.
	_, err := rfw.ResponseWriter.Write(encodeErrorBody(rfw.requestID()))
	return err
}

// relabelAsJSON labels the head for a JSON body the filter writes in place of
// the backend's, however the backend labeled it. FlushAndFilter has already
// dropped the backend's entity headers, so only the media type is set here.
func (rfw *ResponseFilteringWriter) relabelAsJSON() {
	rfw.ResponseWriter.Header().Set("Content-Type", "application/json")
}

// dropBackendTrailers removes the backend's trailers from the head before
// FlushAndFilter commits it. httputil.ReverseProxy announces them in a Trailer
// header and, once the body is copied, stores their values in the head map: under
// their own names when the backend sent only the announced ones, under
// http.TrailerPrefix otherwise. Because the head is still uncommitted then, the
// announced values would go out as ordinary header fields. A filtered body is
// rewritten, so trailers such as a digest describe bytes that are not sent.
func (rfw *ResponseFilteringWriter) dropBackendTrailers() {
	h := rfw.Header()
	for _, announced := range h.Values("Trailer") {
		for _, name := range strings.Split(announced, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	h.Del("Trailer")
	for key := range h {
		if strings.HasPrefix(key, http.TrailerPrefix) {
			delete(h, key)
		}
	}
}

// Flush implements http.Flusher. httputil.ReverseProxy with FlushInterval: -1
// calls it through http.NewResponseController after each body write, once on a
// timer that can fire before the first write, and once after the body is copied
// when the backend sent trailers, to force chunked encoding before it stores the
// trailer values in the head map.
//
// For a method whose response is filtered, Flush does nothing. Write buffers
// the whole body, so a flush would stream no bytes; it would only commit the
// status and headers before FlushAndFilter can change them. FlushAndFilter
// commits the head once, with the final status (a 500 when it fails closed on a
// 2xx), Content-Type, and Cache-Control, and without the backend's entity
// headers or trailers.
// ResponseController stops at this method and does not unwrap to the underlying
// writer, because the writer has no Unwrap.
//
// For any other method, Flush commits the recorded backend status and flushes
// the underlying writer, which sends the head early. Without the explicit
// WriteHeader, the first flush would send an implicit 200 in place of a non-2xx
// backend status. Content-Length is deleted first because the head goes out here,
// before FlushAndFilter has written any of the body, and could not be corrected
// afterwards. The body on this path is forwarded unchanged, so the backend's
// length would still match it. The deletion dates from when Flush also committed
// filtered responses, and its only effect here is that net/http chunks the body.
func (rfw *ResponseFilteringWriter) Flush() {
	if requiresResponseFiltering(rfw.method) {
		return
	}
	if flusher, ok := rfw.ResponseWriter.(http.Flusher); ok {
		rfw.ResponseWriter.Header().Del("Content-Length")
		rfw.ResponseWriter.WriteHeader(rfw.statusCode)
		flusher.Flush()
	}
}

// applyResponseCachePolicy prevents a caller-specific tools, prompts,
// resources, resource-template, or events view from being reused across authorization
// contexts by an HTTP cache. It applies to every filtered list, including a
// list result that carries no caching hints of its own. FlushAndFilter calls it
// for every filtered method before any path commits the head, whatever the
// response's media type, and after dropBackendTrailers, which could otherwise
// delete it.
func (rfw *ResponseFilteringWriter) applyResponseCachePolicy() {
	switch responseFilterForMethod(rfw.method) {
	case responseFilterTools, responseFilterPrompts, responseFilterResources, responseFilterResourceTemplates,
		responseFilterEvents:
		rfw.ResponseWriter.Header().Set("Cache-Control", "private, no-store")
	case responseFilterNone, responseFilterSkills, responseFilterFindTool:
		// These filters set no private caching hints in the result.
	}
}

func (rfw *ResponseFilteringWriter) processJSONResponse(rawResponse []byte) error {
	message, err := jsonrpc2.DecodeMessage(rawResponse)
	response, ok := message.(*jsonrpc2.Response)
	if err != nil || !ok {
		// Not a clean Response. The disguised-result bypass (#5257) is
		// transport-independent, so apply the same check here as on the SSE
		// path: if a non-Response, undecodable, or batch frame still carries a
		// result, fail closed rather than passing the smuggled list through.
		// mayCarryResult also catches a result nested past encoding/json's depth cap,
		// which carriesResult cannot see. The GET stream fails the same case closed.
		if mayCarryResult(rawResponse, [][]byte{rawResponse}, err) {
			slog.Warn("JSON response carried a result outside a clean Response frame; dropping as a protocol violation",
				"method", rfw.method)
			// A batch is replaced wholesale by this single error envelope
			// even if only one of many elements carried the smuggled
			// result: JSON-RPC does define batch responses, but we don't
			// attempt a partial one here, and mcpparser.ParsingMiddleware
			// already rejects batch requests outright (see #5745), so a
			// batch response on this path is already off-spec traffic.
			// Fail-closed is the right side to err on regardless.
			id := rfw.requestID()
			if id == (jsonrpc2.ID{}) {
				id = topLevelID(rawResponse)
			}
			return rfw.writeErrorResponse(id,
				errors.New("dropped a frame carrying a result outside a clean Response"))
		}
		rfw.ResponseWriter.WriteHeader(rfw.statusCode)
		_, werr := rfw.ResponseWriter.Write(rawResponse)
		return werr
	}

	filteredData, err := rfw.filterAndEncode(response)
	if err != nil {
		return rfw.writeErrorResponse(response.ID, err)
	}

	rfw.ResponseWriter.WriteHeader(rfw.statusCode)
	_, err = rfw.ResponseWriter.Write(filteredData)
	return err
}

// filterAndEncode filters a Response and encodes the result for the wire.
func (rfw *ResponseFilteringWriter) filterAndEncode(response *jsonrpc2.Response) ([]byte, error) {
	filteredResponse, err := rfw.filterListResponse(response)
	if err != nil {
		return nil, err
	}
	return jsonrpc2.EncodeMessage(filteredResponse)
}

// sseLine pairs one scanned SSE line with the terminator that followed it in
// the raw body: "\n", or nil for a final line with none. Lines are split on
// LF only (see processSSEResponse), so a line that was actually terminated by
// "\r\n" keeps its trailing "\r" as the last byte of text -- text+term always
// reproduces exactly the bytes that were scanned.
type sseLine struct {
	text []byte
	term []byte
}

// processSSEResponse rewrites a text/event-stream body per SSE framing rules
// rather than treating it as an arbitrary sequence of lines: within one
// event, all `data:` field values concatenate (joined by LF, per spec) into a
// single payload, and a blank line is structural — it dispatches the event
// rather than being emittable content in its own right.
//
// Lines are split on LF only, matching the go-sdk client (mcp/event.go), which
// never treats a lone CR as a line terminator. A client that honours a lone CR
// (WHATWG) can read data this split cannot see, so an event with a lone CR whose
// data carries a result, read that way, fails closed (eventHasLoneCR). Splitting
// on CR too caused an earlier regression with the go-sdk client.
//
// Every line is re-emitted with the same terminator it was scanned with, so
// the output is structurally identical to the input (minus a leading UTF-8
// BOM, stripped below); only `data:` payloads are rewritten.
func (rfw *ResponseFilteringWriter) processSSEResponse(rawResponse []byte) error {
	// Note: this routine is adapted from the one in pkg/mcp/tool_filter.go.
	// I don't see an obvious way to factor out the commonalities, so I'm
	// duplicating it here, but we should refactor response parsing
	// respecting mime types to a common routine.
	// Commit the recorded status before writing the first event. Flush does not
	// commit for a filtered method, so this is the head's only commit; without
	// it, the first body write would send an implicit 200 in place of a non-2xx
	// backend status.
	rfw.ResponseWriter.WriteHeader(rfw.statusCode)

	// A client strips a leading BOM per the WHATWG UTF-8 decode algorithm
	// before parsing lines, so strip it here too: otherwise the first line's
	// "data:" prefix wouldn't match and the event would pass through
	// unfiltered.
	rawResponse = bytes.TrimPrefix(rawResponse, mcpparser.UTF8BOM)

	// A trailing event with no closing blank line is filtered like any other:
	// processSSELines resolves it too. Its bytes are written without a
	// terminator the backend did not send.
	outputLines := processSSELines(parseSSELines(rawResponse), rfw.resolveSSEEvent)

	for _, l := range outputLines {
		if _, err := rfw.ResponseWriter.Write(l.text); err != nil {
			return fmt.Errorf("%w: %w", errBug, err)
		}
		if _, err := rfw.ResponseWriter.Write(l.term); err != nil {
			return fmt.Errorf("%w: %w", errBug, err)
		}
	}

	return nil
}

// resolveSSEEvent assembles the `data:` payload of one SSE event (the lines
// between two blank lines, exclusive) and returns the lines to emit in its
// place. An event with no `data:` field (e.g. a bare "event: ping") or whose
// assembled payload passes filterSSEEventData unchanged is returned as-is.
func (rfw *ResponseFilteringWriter) resolveSSEEvent(event []sseLine) []sseLine {
	if len(event) == 0 {
		return nil
	}
	dataValues, assembled, loneCR := assembleSSEEvent(event)
	if loneCR {
		body := rfw.errorResponseBody(rfw.requestID(), errors.New("event carries a bare CR line break that the filter cannot split"))
		return errorEventLines(body)
	}
	if len(assembled) == 0 {
		// No data field, or an empty data buffer: a client never dispatches an empty
		// data buffer, so there is nothing to classify or fail closed on.
		return event
	}
	return rfw.resolveAssembled(event, dataValues, assembled)
}

// assembleSSEEvent joins the data: values of one SSE event. loneCR reports an
// event with a bare CR line break, which a client that honours CR would split,
// so the filter cannot read it as written. assembled is empty when the event has
// no data: field or an empty payload.
func assembleSSEEvent(event []sseLine) (dataValues [][]byte, assembled []byte, loneCR bool) {
	if eventHasLoneCR(event) {
		return nil, nil, true
	}
	dataValues = eventDataValues(event)
	if len(dataValues) == 0 {
		return nil, nil, false
	}
	// No whole-buffer trim needed here: the per-value trim in eventDataValues
	// already leaves nothing but JSON-significant bytes at either edge of the join.
	return dataValues, bytes.Join(dataValues, []byte("\n")), false
}

// resolveAssembled filters an event whose lone-CR check and data join were already
// done by the caller. dataValues and assembled are that join: assembled is non-empty.
// The GET stream's filterEvent calls it for frames that are not a clean Response, so
// those checks run once per event.
func (rfw *ResponseFilteringWriter) resolveAssembled(event []sseLine, dataValues [][]byte, assembled []byte) []sseLine {
	replacement, failedClosed := rfw.filterSSEEventData(assembled)
	if replacement == nil {
		replacement, failedClosed = rfw.probeValuesForSmuggledResult(dataValues)
	}
	if replacement == nil {
		return event
	}
	return rebuildEventWithPayload(event, replacement, failedClosed)
}

// resolveDecodedResponse is resolveAssembled for an event whose payload the caller
// already decoded as a clean Response with a list or find_tool result. It filters
// that response directly, so the payload is not decoded a second time. The failure
// is logged once here, and the client gets the generic error body.
func (rfw *ResponseFilteringWriter) resolveDecodedResponse(event []sseLine, response *jsonrpc2.Response) []sseLine {
	filteredData, ferr := rfw.filterAndEncode(response)
	if ferr != nil {
		slog.Warn("emitting a JSON-RPC error in place of an SSE frame that failed to filter",
			"method", rfw.method, "error", ferr)
		return rebuildEventWithPayload(event, encodeErrorBody(response.ID), true)
	}
	return rebuildEventWithPayload(event, filteredData, false)
}

// errorEventLines replaces a whole event with one `data:` line carrying body. It is
// used when the event's data cannot be located line by line, as with a lone CR.
func errorEventLines(body []byte) []sseLine {
	return []sseLine{{text: append([]byte("data: "), body...), term: []byte("\n")}}
}

// eventHasLoneCR reports whether an event has a bare CR that a spec client reads
// as a line break, and whose data, read that way, carries a result. The LF-only
// split cannot see such data, so the caller fails the event closed. A CR at the
// end of a line is the first half of a CRLF terminator and is not lone. The LF
// split stays as it is: splitting on CR too caused an earlier regression with the
// go-sdk client.
func eventHasLoneCR(event []sseLine) bool {
	var raw []byte
	lone := false
	for _, l := range event {
		if i := bytes.IndexByte(l.text, '\r'); i != -1 && i != len(l.text)-1 {
			lone = true
		}
		raw = append(raw, l.text...)
		raw = append(raw, l.term...)
	}
	if !lone {
		return false
	}
	// Read the event as a CR-honouring client does: CRLF, CR and LF all end a line.
	view := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\r"), []byte("\n"))
	// A CR-honouring client also ends an event at a blank line inside this LF event,
	// so each such event is checked on its own. Joining across them would let a
	// junk event hide a result in the next one.
	for _, ev := range splitOnBlankLines(parseSSELines(view)) {
		var evRaw []byte
		for _, l := range ev {
			evRaw = append(evRaw, l.text...)
			evRaw = append(evRaw, l.term...)
		}
		values := eventDataValues(ev)
		joined := bytes.Join(values, []byte("\n"))
		// mayCarryResult also catches a result nested past the depth cap in this piece.
		_, decodeErr := jsonrpc2.DecodeMessage(joined)
		if mayCarryResult(joined, values, decodeErr) || sseCarriesResult(evRaw) {
			return true
		}
	}
	return false
}

// splitOnBlankLines groups lines into events, each ending at a blank line.
func splitOnBlankLines(lines []sseLine) [][]sseLine {
	var events [][]sseLine
	var cur []sseLine
	for _, l := range lines {
		if len(bytes.TrimRight(l.text, "\r")) == 0 {
			if len(cur) > 0 {
				events = append(events, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		events = append(events, cur)
	}
	return events
}

// hasDataLine reports whether body has at least one SSE data field.
func hasDataLine(body []byte) bool {
	return len(eventDataValues(parseSSELines(body))) > 0
}

// eventDataValues extracts one event's `data:` field values, in order, each
// trimmed exactly as the client trims it.
func eventDataValues(event []sseLine) [][]byte {
	var dataValues [][]byte
	for _, l := range event {
		// A line ending in "\r\n" keeps that "\r" as the trailing byte of
		// l.text (see sseLine), so trim it before matching the "data:"
		// prefix -- mirroring the client, which strips trailing "\r\n" from
		// every line before inspecting it (mcp/event.go).
		trimmed := bytes.TrimRight(l.text, "\r")
		// A bare "data" line with no colon, or one with a space before the
		// colon ("data :foo"), doesn't match the "data:" prefix below, so both
		// are excluded from assembly here, unlike strict WHATWG grammar (which
		// treats a bare "data" as a field with an empty value). That's safe
		// for two reasons: (1) the only effect on a spec-compliant client's
		// assembled buffer is one extra LF, which is JSON-insignificant
		// whitespace outside a string literal and can never turn JSON we'd
		// reject into JSON a client would accept; (2) for
		// "data :foo", bytes.Cut on the raw line yields before == "data " (not
		// "data"), so the go-sdk's own line parser ignores it too, exactly
		// like us and strict WHATWG.
		data, ok := bytes.CutPrefix(trimmed, []byte("data:"))
		if !ok {
			continue
		}
		// Per the WHATWG EventSource grammar, exactly one leading space after
		// "data:" is part of the field delimiter, not the payload. Stripping
		// more (or a differently-positioned space) would corrupt a payload
		// split mid-string-literal across lines.
		data, _ = bytes.CutPrefix(data, []byte(" "))
		// TrimSpace each value independently, before joining, not on the
		// assembled buffer afterward. Go's JSON scanner treats only SP, TAB,
		// CR and LF as whitespace, but unicode.IsSpace also covers U+000B,
		// U+000C, U+0085, U+00A0, U+1680 and U+3000 -- and the go-sdk client
		// trims each data value with exactly this function before joining
		// (mcp/event.go), not the whole buffer once at the end. A
		// whole-buffer trim only catches one of those bytes sitting at the
		// very front or back of the assembled payload; one sitting at an
		// interior boundary between two data: lines of the SAME event
		// survived undetected, because it was never at either edge of the
		// joined buffer. Trimming here catches it regardless of position.
		data = bytes.TrimSpace(data)
		dataValues = append(dataValues, data)
	}
	return dataValues
}

// probeValuesForSmuggledResult is the fallback for an event whose assembled
// payload was undecodable as a whole. filterSSEEventData's carriesResult scan
// stops at the first undecodable JSON value in the joined payload, so a
// well-formed result-bearing value sitting right after a malformed one within
// the SAME event would otherwise ride through as "undecodable, nothing to
// filter" -- reopening the split-payload bypass this rewrite exists to close
// (#5257), just one line lower than before. Probing each value independently
// only ever turns a pass-through into a fail-closed error envelope, never the
// reverse, so it cannot itself reintroduce a bypass. A nil replacement means
// no value carried a result and the event genuinely needs no filtering.
func (rfw *ResponseFilteringWriter) probeValuesForSmuggledResult(dataValues [][]byte) (replacement []byte, failedClosed bool) {
	for _, v := range dataValues {
		if carriesResult(v) {
			slog.Warn("SSE event's assembled payload was undecodable but an individual data value carries a result; failing closed",
				"method", rfw.method)
			return rfw.errorResponseBody(rfw.requestID(),
				errors.New("dropped a frame carrying a result outside a clean Response")), true
		}
	}
	return nil, false
}

// rebuildEventWithPayload re-emits one event's lines with replacement standing
// in for the first `data:` line's value, dropping the later `data:` lines whose
// content is already folded into it.
func rebuildEventWithPayload(event []sseLine, replacement []byte, failedClosed bool) []sseLine {
	out := make([]sseLine, 0, len(event))
	replaced := false
	for _, l := range event {
		trimmed := bytes.TrimRight(l.text, "\r")
		// The go-sdk streamable client only dispatches unnamed ("message")
		// events, so a named event's own "event:" field would silently
		// swallow the fail-closed envelope substituted below, reproducing
		// the #6037 hang. Drop it: the substituted payload is either the
		// error envelope itself or a freshly filtered result, neither of
		// which the original event name describes any more.
		if failedClosed && bytes.HasPrefix(trimmed, []byte("event:")) {
			continue
		}
		if !bytes.HasPrefix(trimmed, []byte("data:")) {
			out = append(out, l)
			continue
		}
		if replaced {
			// Subsequent data: lines are already folded into the assembled
			// payload; only the first line carries it.
			continue
		}
		// A "\r\n"-terminated line keeps that "\r" as l.text's trailing
		// byte (see sseLine), not as part of l.term. Since the replacement
		// text discards l.text entirely, re-attach any such trailing "\r" to
		// the terminator here -- otherwise a CRLF-terminated data line would
		// silently downgrade to bare LF once filtered, while an untouched
		// (pass-through) line keeps its CRLF because it reuses l.text verbatim.
		term := l.term
		if cr := l.text[len(trimmed):]; len(cr) > 0 {
			term = append(append([]byte{}, cr...), term...)
		}
		// jsonrpc2.EncodeMessage and json.Marshal both escape newlines, so
		// replacement can never contain a raw line separator and is always
		// safe to emit as a single data: line.
		out = append(out, sseLine{text: append([]byte("data: "), replacement...), term: term})
		replaced = true
	}
	return out
}

// filterSSEEventData classifies an event's assembled data payload and returns
// the payload to emit in its place, plus whether that payload is a fail-closed
// error envelope (as opposed to a successfully filtered result). A nil
// replacement means the event's lines pass through unchanged, and failedClosed
// is meaningless in that case.
func (rfw *ResponseFilteringWriter) filterSSEEventData(data []byte) (replacement []byte, failedClosed bool) {
	message, decodeErr := jsonrpc2.DecodeMessage(data)
	response, isResponse := message.(*jsonrpc2.Response)
	switch {
	case isResponse:
		filteredData, ferr := rfw.filterAndEncode(response)
		if ferr != nil {
			// errorResponseBody logs ferr itself, so don't repeat it here.
			slog.Warn("emitting a JSON-RPC error in place of an SSE frame that failed to filter",
				"method", rfw.method)
			return rfw.errorResponseBody(response.ID, ferr), true
		}
		return filteredData, false
	case carriesResult(data):
		// The frame is not a clean Response but still carries a result. This
		// covers a non-Response type (a request/notification frame smuggling a
		// result), a decode error (missing or invalid jsonrpc tag, a response
		// frame with no or a non-scalar id), and a batch array. All are
		// upstream-controlled shapes that would otherwise leak the very list
		// this filter scrubs (#5257). Fail closed with an explicit error
		// envelope rather than dropping the event silently: an event
		// dispatched with an empty data buffer isn't delivered to the
		// client's handler at all, leaving it hanging on its own timeout
		// (#6037).
		slog.Warn("SSE event carried a result outside a clean Response frame; failing closed as a protocol violation",
			"method", rfw.method)
		return rfw.errorResponseBody(rfw.requestID(),
			errors.New("dropped a frame carrying a result outside a clean Response")), true
	case decodeErr != nil && namesResultKey(data):
		// Undecodable, but it names "result": a result nested past the JSON depth cap is
		// invisible to carriesResult, so it is failed closed like a smuggled one.
		slog.Warn("SSE event named a result but could not be decoded; failing closed",
			"method", rfw.method)
		return rfw.errorResponseBody(rfw.requestID(),
			errors.New("dropped a frame carrying a result outside a clean Response")), true
	case decodeErr != nil:
		// Genuinely undecodable and no smuggled result. Pass through unfiltered.
		slog.Debug("SSE event data could not be decoded as JSON-RPC; passing through unfiltered",
			"method", rfw.method, "error", decodeErr)
		return nil, false
	default:
		// Genuine non-Response frame (e.g. an interleaved notifications/*
		// message) with no result payload. Routine SSE traffic, so log at
		// Debug to keep the suspicious branches above from being buried.
		slog.Debug("SSE event data was not a JSON-RPC Response; passing through unfiltered",
			"method", rfw.method)
		return nil, false
	}
}

type responseFilterKind uint8

const (
	responseFilterNone responseFilterKind = iota
	responseFilterTools
	responseFilterPrompts
	responseFilterResources
	responseFilterResourceTemplates
	responseFilterSkills
	responseFilterEvents
	responseFilterFindTool
)

// responseFilterForMethod is the authoritative mapping from an MCP method to
// its response filter. Keeping eligibility and dispatch behind this one mapping
// prevents a protected list method from being intercepted but passed through
// because it was added to only one of two method lists.
// listKind is one list result: the member that names it in a result, the method
// whose response it answers, and the filter that scrubs it. listKinds is the only
// table that lists them; the GET stream's member map is derived from it.
type listKind struct {
	member string
	method string
	kind   responseFilterKind
}

var listKinds = []listKind{
	{member: "tools", method: string(mcp.MethodToolsList), kind: responseFilterTools},
	{member: "prompts", method: string(mcp.MethodPromptsList), kind: responseFilterPrompts},
	{member: "resources", method: string(mcp.MethodResourcesList), kind: responseFilterResources},
	{member: "resourceTemplates", method: string(mcp.MethodResourcesTemplatesList), kind: responseFilterResourceTemplates},
	{member: "skills", method: "skills/list", kind: responseFilterSkills},
	{member: "events", method: "events/list", kind: responseFilterEvents},
}

func responseFilterForMethod(method string) responseFilterKind {
	for _, lk := range listKinds {
		if lk.method == method {
			return lk.kind
		}
	}
	if method == optimizerdec.FindToolName {
		return responseFilterFindTool
	}
	return responseFilterNone
}

// requiresResponseFiltering reports whether the method needs response filtering.
func requiresResponseFiltering(method string) bool {
	return responseFilterForMethod(method) != responseFilterNone
}

// carriesResult reports whether a data payload contains a JSON-RPC "result"
// field, either directly on an object or in any element of a batch array. A
// frame that is not a clean Response (a request/notification smuggling a
// result, a shape DecodeMessage rejects, or a batch array) but still carries a
// result must not pass through: it would leak the list the filter exists to
// scrub. See issue #5257.
//
// The payload may hold more than one top-level JSON value: an SSE event's
// assembled data can concatenate several messages (e.g. a notification and a
// response, one per data: line) into something DecodeMessage rejects as a
// single value. json.Decoder reads one JSON value at a time and stops at the
// first one it can't decode, rather than Unmarshal-ing the whole payload as
// one document, so a result-bearing value after the first is still caught
// instead of making the whole payload look undecodable. Stopping there
// (rather than trying to resync past the bad value) is safe: a payload the
// decoder can't parse value-by-value isn't a single parseable JSON document
// either, so no strict client can read past that point.
func carriesResult(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false // EOF, or malformed JSON with nothing left to check
		}
		if valueCarriesResult(value) {
			return true
		}
	}
}

// valueCarriesResult applies carriesResult's check to a single JSON value.
func valueCarriesResult(value json.RawMessage) bool {
	trimmed := bytes.TrimSpace(value)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '{':
		return objectCarriesResult(trimmed)
	case '[':
		// A single level, not recursive: a JSON-RPC batch is a flat array of
		// message objects, so that's the whole legitimate surface. Recursing
		// through nested arrays is O(d^2) on encoding/json's own nesting cap
		// (10000), an easy amplification handle for something no client
		// actually flattens.
		var batch []json.RawMessage
		if json.Unmarshal(trimmed, &batch) != nil {
			return false
		}
		for _, el := range batch {
			elTrimmed := bytes.TrimSpace(el)
			if len(elTrimmed) == 0 || elTrimmed[0] != '{' {
				continue
			}
			if objectCarriesResult(elTrimmed) {
				return true
			}
		}
	}
	return false
}

// sseCarriesResult reports whether rawResponse contains an SSE "data:" line
// whose payload carries a JSON-RPC result. It is a lightweight detector, used
// only to decide whether a body with an unrecognized media type needs the
// full SSE processing path (which applies its own event-based filtering and
// fail-closed rules). The tool filter's counterpart is
// eventStreamMayCarryToolsList in pkg/mcp/tools_list_response.go.
func sseCarriesResult(rawResponse []byte) bool {
	normalized := bytes.ReplaceAll(rawResponse, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	for _, line := range bytes.Split(normalized, []byte("\n")) {
		if data, ok := bytes.CutPrefix(line, []byte("data:")); ok && carriesResult(data) {
			return true
		}
	}
	return false
}

// bodyShape is the framing a body with an unrecognized media type carries a
// JSON-RPC result in.
type bodyShape int

const (
	bodyShapeNone bodyShape = iota
	bodyShapeJSON
	bodyShapeSSE
)

// sniffBodyShape reports which framing body carries a JSON-RPC result in. JSON is
// checked first, then SSE. A body carrying no result in either is bodyShapeNone.
// Both the buffered FlushAndFilter path and the SSE stream writer call it, so the
// rules for mislabeled bodies live in one place. body must have its BOM removed.
func sniffBodyShape(body []byte) bodyShape {
	switch {
	case carriesResult(body):
		return bodyShapeJSON
	case sseCarriesResult(body):
		return bodyShapeSSE
	default:
		return bodyShapeNone
	}
}

// objectCarriesResult reports whether a trimmed JSON object value has a
// "result" key present, including an explicit `"result":null` — RawMessage's
// UnmarshalJSON runs even for a JSON null, so probe.Result is non-nil (the
// 4 bytes "null") whenever the key exists at all. Treating a null result as
// carrying one is deliberate: it's the fail-closed direction.
func objectCarriesResult(trimmedObject json.RawMessage) bool {
	var probe struct {
		Result json.RawMessage `json:"result"`
	}
	return json.Unmarshal(trimmedObject, &probe) == nil && probe.Result != nil
}

// noShapeAction is what to do with a sniffed body that has no JSON-RPC or SSE result shape.
type noShapeAction int

const (
	// noShapePassThrough writes the body unchanged.
	noShapePassThrough noShapeAction = iota
	// noShapeFilterSSE filters the body per event, because it has data lines.
	noShapeFilterSSE
	// noShapeReject answers the body with an error that carries the request id.
	noShapeReject
)

// decideNoShapeBody is the one place that decides a body with no recognised shape.
// Both the POST path and the GET stream call it. A body with data lines is filtered per
// event, so a result split across data lines is still seen. Any other body that names
// "result" is rejected when rejectNamed is set. The POST path sets it only when the body
// does not decode, because a clean Response with a null result is still answered as is.
func decideNoShapeBody(body []byte, rejectNamed bool) noShapeAction {
	if hasDataLine(body) {
		return noShapeFilterSSE
	}
	if rejectNamed && namesResultKey(body) {
		return noShapeReject
	}
	return noShapePassThrough
}

// sniffAction is the decision for a 2xx body whose media type is neither
// application/json nor text/event-stream. classifyUnlabeledBody makes it once, for
// both the POST path and the GET stream. Each caller then acts on it with its own
// writer and request id.
type sniffAction int

const (
	// sniffFilterJSON: a clean JSON-RPC Response, filtered as one.
	sniffFilterJSON sniffAction = iota
	// sniffRejectJSON: a JSON body carries a result that is not a clean Response.
	sniffRejectJSON
	// sniffFilterSSE: the body is filtered per event.
	sniffFilterSSE
	// sniffRejectNamed: the body names a result that cannot be decoded.
	sniffRejectNamed
	// sniffPassThrough: no result in either shape, so the body is written unchanged.
	sniffPassThrough
)

// classifyUnlabeledBody picks the action for such a body. It checks the shape first,
// in the order the POST path always used.
func classifyUnlabeledBody(body []byte) sniffAction {
	switch sniffBodyShape(body) {
	case bodyShapeJSON:
		message, _ := jsonrpc2.DecodeMessage(body)
		if _, ok := message.(*jsonrpc2.Response); ok {
			return sniffFilterJSON
		}
		return sniffRejectJSON
	case bodyShapeSSE:
		return sniffFilterSSE
	case bodyShapeNone:
	}
	_, derr := jsonrpc2.DecodeMessage(body)
	switch decideNoShapeBody(body, derr != nil) {
	case noShapeFilterSSE:
		return sniffFilterSSE
	case noShapeReject:
		return sniffRejectNamed
	case noShapePassThrough:
		return sniffPassThrough
	}
	return sniffPassThrough
}

// filterListResponse filters the list response based on authorization policies
func (rfw *ResponseFilteringWriter) filterListResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	if response.Error != nil {
		// A Response carrying both error and result is a protocol violation:
		// DecodeMessage populates both fields as given, and some clients
		// (e.g. the reference TS SDK's zod schema) silently strip the
		// unexpected "error" key and treat it as a successful result. Fail
		// closed rather than passing the smuggled list through under cover
		// of the error field. See #5257.
		// A literal `"result":null` is exempted: DecodeMessage sets Result to
		// the non-nil 4 bytes "null" whenever the key is present at all (see
		// objectCarriesResult), so without this a legitimate upstream error
		// that happens to carry an explicit null result would lose its own
		// code (e.g. -32601) to our generic internal-error envelope for no
		// security benefit -- a null result can never carry a list, so
		// failing closed on it buys nothing.
		if response.Result != nil && !bytes.Equal(bytes.TrimSpace(response.Result), []byte("null")) {
			return nil, errors.New("response carried both error and result")
		}
		// If there's an error and no result (or an explicit null result), don't filter
		return response, nil
	}

	if response.Result == nil {
		// If there's no result, don't filter
		return response, nil
	}

	// Filter based on the method. responseFilterForMethod is shared with the
	// eligibility check in FlushAndFilter so these cases cannot drift apart.
	switch responseFilterForMethod(rfw.method) {
	case responseFilterTools:
		return rfw.filterToolsResponse(response)
	case responseFilterPrompts:
		return rfw.filterPromptsResponse(response)
	case responseFilterResources:
		return rfw.filterResourcesResponse(response)
	case responseFilterResourceTemplates:
		return rfw.filterResourceTemplatesResponse(response)
	case responseFilterSkills:
		return rfw.filterSkillsResponse(response)
	case responseFilterEvents:
		return rfw.filterEventsResponse(response)
	case responseFilterFindTool:
		return rfw.filterFindToolResponse(response)
	case responseFilterNone:
		return nil, fmt.Errorf("no response filter for method %q", rfw.method)
	}
	return nil, fmt.Errorf("unknown response filter for method %q", rfw.method)
}

// filterToolsResponse filters tools based on call_tool authorization
func (rfw *ResponseFilteringWriter) filterToolsResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	members, rawTools, err := decodeFilterableListResult(response.Result, "tools", "name")
	if err != nil {
		return nil, fmt.Errorf("validating tools list response: %w", err)
	}
	if err := validateToolAnnotations(rawTools); err != nil {
		return nil, fmt.Errorf("validating tools list response: %w", err)
	}

	// The typed descriptors feed policy evaluation and the annotation cache;
	// the filtered result carries the backend's raw descriptors.
	var listResult mcp.ListToolsResult
	if err := json.Unmarshal(response.Result, &listResult); err != nil {
		return nil, fmt.Errorf("decoding tools list response: %w", err)
	}
	if len(listResult.Tools) != len(rawTools) {
		return nil, errors.New("decoded tools do not match the raw tools list")
	}

	// When the optimizer is enabled, its meta-tools (find_tool, call_tool) appear
	// in tools/list instead of real backend tools. These meta-tools won't match
	// any operator-written Cedar policy (which references real tool names), so
	// default-deny would filter them out — leaving the client with zero tools.
	// Authorization for the underlying backend tools is enforced by the authz
	// middleware: call_tool requests are intercepted and the inner tool_name
	// argument is authorized against Cedar policy before the request is served.
	// See: https://github.com/stacklok/toolhive/issues/4373
	permitted := make([]json.RawMessage, 0, len(rawTools))
	regular := []mcp.Tool{}
	regularIndexes := []int{}
	for i, t := range listResult.Tools {
		if _, ok := rfw.passThroughTools[t.Name]; ok {
			permitted = append(permitted, rawTools[i])
		} else {
			regular = append(regular, t)
			regularIndexes = append(regularIndexes, i)
		}
	}

	// Populate annotation cache from the non-pass-through tools so that
	// subsequent tools/call requests can look up annotations. Pass-through
	// meta-tools are never authorized through the cache, and caching their hints
	// would apply them to a backend tool that shares the meta-tool's name when
	// call_tool authorizes that inner tool_name.
	if rfw.annotationCache != nil {
		rfw.annotationCache.SetFromToolsList(regular)
	}

	// authorizedToolIndexes checks each tool against the caller's Cedar policies
	// (injecting annotations into context for when-clause evaluation) and returns
	// the positions of the tools the caller is authorized to read.
	for _, index := range authorizedToolIndexes(rfw.request.Context(), rfw.authorizer, regular) {
		permitted = append(permitted, rawTools[regularIndexes[index]])
	}

	return filteredListResponse(response.ID, members, "tools", permitted)
}

// filterPromptsResponse filters prompts based on get_prompt authorization
func (rfw *ResponseFilteringWriter) filterPromptsResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	members, rawPrompts, err := decodeFilterableListResult(response.Result, "prompts", "name")
	if err != nil {
		return nil, fmt.Errorf("validating prompts list response: %w", err)
	}

	// The typed descriptors are validated and authorized; the filtered result
	// carries the backend's raw descriptors.
	var listResult mcp.ListPromptsResult
	if err := json.Unmarshal(response.Result, &listResult); err != nil {
		return nil, fmt.Errorf("decoding prompts list response: %w", err)
	}
	if len(listResult.Prompts) != len(rawPrompts) {
		return nil, errors.New("decoded prompts do not match the raw prompts list")
	}

	permitted := make([]json.RawMessage, 0, len(rawPrompts))
	for i, prompt := range listResult.Prompts {
		// Check if the user is authorized to get this prompt
		authorized, err := rfw.authorizer.AuthorizeWithJWTClaims(
			rfw.request.Context(),
			authorizers.MCPFeaturePrompt,
			authorizers.MCPOperationGet,
			prompt.Name,
			nil, // No arguments for the authorization check
		)
		if err != nil {
			slog.Warn("Authorization check failed for prompt, skipping",
				"prompt", prompt.Name, "error", err)
			continue
		}

		if authorized {
			permitted = append(permitted, rawPrompts[i])
		} else {
			slog.Debug("Prompt denied by authorization policy",
				"prompt", prompt.Name)
		}
	}

	if denied := len(listResult.Prompts) - len(permitted); denied > 0 {
		slog.Debug("Authorization policy filtered prompts",
			"total", len(listResult.Prompts), "allowed", len(permitted), "denied", denied)
	}

	return filteredListResponse(response.ID, members, "prompts", permitted)
}

// filterResourcesResponse filters resources based on read_resource authorization
func (rfw *ResponseFilteringWriter) filterResourcesResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	members, rawResources, err := decodeFilterableListResult(response.Result, "resources", "uri")
	if err != nil {
		return nil, fmt.Errorf("validating resources list response: %w", err)
	}

	// The typed descriptors are validated and authorized; the filtered result
	// carries the backend's raw descriptors.
	var listResult mcp.ListResourcesResult
	if err := json.Unmarshal(response.Result, &listResult); err != nil {
		return nil, fmt.Errorf("decoding resources list response: %w", err)
	}
	if len(listResult.Resources) != len(rawResources) {
		return nil, errors.New("decoded resources do not match the raw resources list")
	}

	permitted := make([]json.RawMessage, 0, len(rawResources))
	for i, resource := range listResult.Resources {
		// Check if the user is authorized to read this resource
		authorized, err := rfw.authorizer.AuthorizeWithJWTClaims(
			rfw.request.Context(),
			authorizers.MCPFeatureResource,
			authorizers.MCPOperationRead,
			resource.URI,
			nil, // No arguments for the authorization check
		)
		if err != nil {
			slog.Warn("Authorization check failed for resource, skipping",
				"resource", resource.URI, "error", err)
			continue
		}

		if authorized {
			permitted = append(permitted, rawResources[i])
		} else {
			slog.Debug("Resource denied by authorization policy",
				"resource", resource.URI)
		}
	}

	if denied := len(listResult.Resources) - len(permitted); denied > 0 {
		slog.Debug("Authorization policy filtered resources",
			"total", len(listResult.Resources), "allowed", len(permitted), "denied", denied)
	}

	return filteredListResponse(response.ID, members, "resources", permitted)
}

// cachingHintMembers are the MCP result members that tell a client or a shared
// cache whether, and for how long, a list result may be reused.
var cachingHintMembers = []string{"cacheScope", "ttlMs"}

// decodeFilterableListResult decodes a tools, prompts, or resources list
// result for filtering. On top of decodeListResult's checks it rejects
// ambiguous spellings of the caching hints, because filteredListResponse
// overrides them and a client must not be able to read the backend's value
// under an alias instead.
func decodeFilterableListResult(
	data json.RawMessage,
	listField, identifierField string,
) ([]mcpparser.JSONObjectMember, []json.RawMessage, error) {
	members, items, err := decodeListResult(data, listField, identifierField)
	if err != nil {
		return nil, nil, err
	}
	for _, hint := range cachingHintMembers {
		if _, _, err := mcpparser.UniqueCanonicalMember(members, hint); err != nil {
			return nil, nil, err
		}
	}
	return members, items, nil
}

// toolAnnotationMembers are the annotation members that encoding/json binds
// to the typed tool annotations used for policy evaluation and the annotation
// cache.
var toolAnnotationMembers = jsonMemberNames(reflect.TypeFor[mcp.ToolAnnotation]())

// validateToolAnnotations rejects ambiguous spellings of a tool's annotations
// member and of every member the typed annotations decode. encoding/json
// resolves case-folded aliases and duplicate members, and merges a repeated
// annotations object, so policies could otherwise evaluate hints that differ
// from those in the raw descriptor a filter forwards to the client.
func validateToolAnnotations(rawTools []json.RawMessage) error {
	for i, rawTool := range rawTools {
		toolMembers, err := mcpparser.DecodeJSONObjectMembers(rawTool)
		if err != nil {
			return fmt.Errorf("decoding tools item at index %d: %w", i, err)
		}
		rawAnnotations, ok, err := mcpparser.UniqueCanonicalMember(toolMembers, "annotations")
		if err != nil {
			return fmt.Errorf("tools item at index %d: %w", i, err)
		}
		if !ok || isJSONNull(rawAnnotations) {
			continue
		}
		annotationMembers, err := mcpparser.DecodeJSONObjectMembers(rawAnnotations)
		if err != nil {
			return fmt.Errorf("decoding annotations of tools item at index %d: %w", i, err)
		}
		for _, name := range toolAnnotationMembers {
			if _, _, err := mcpparser.UniqueCanonicalMember(annotationMembers, name); err != nil {
				return fmt.Errorf("annotations of tools item at index %d: %w", i, err)
			}
		}
	}
	return nil
}

// filteredListResponse builds the response for a filtered tools, prompts, or
// resources list. The list member is rewritten to the permitted raw
// descriptors. The permitted list depends on the caller's authorization, so a
// cacheScope or ttlMs member the backend sent is replaced with "private" or 0,
// marking the result private and immediately stale in place of the backend's
// caching hints for its unfiltered list. A caching hint the backend omitted
// stays absent, so a result from a backend that predates these members keeps
// its shape. Every other result member (resultType, _meta, nextCursor, and any
// extension) is kept exactly as the backend sent it.
func filteredListResponse(
	id jsonrpc2.ID,
	members []mcpparser.JSONObjectMember,
	listField string,
	permitted []json.RawMessage,
) (*jsonrpc2.Response, error) {
	replacements := map[string]json.RawMessage{
		listField:    mcpparser.EncodeJSONArrayValues(nil, permitted),
		"cacheScope": json.RawMessage(`"private"`),
		"ttlMs":      json.RawMessage(`0`),
	}

	filteredResult, err := mcpparser.EncodeJSONObjectMembers(nil, members, replacements)
	if err != nil {
		return nil, err
	}
	return &jsonrpc2.Response{
		ID:     id,
		Result: json.RawMessage(filteredResult),
	}, nil
}

// filterResourceTemplatesResponse filters resource templates based on
// read_resource authorization. A template's RFC 6570 URI template is treated
// as the resource identifier, matching the admission semantics used by vMCP.
func (rfw *ResponseFilteringWriter) filterResourceTemplatesResponse(
	response *jsonrpc2.Response,
) (*jsonrpc2.Response, error) {
	result, resourceTemplates, uriTemplates, err := decodeResourceTemplatesListResult(response.Result)
	if err != nil {
		return nil, err
	}

	filteredTemplates := make([]json.RawMessage, 0, len(resourceTemplates))
	for i, resourceTemplate := range resourceTemplates {
		authorized, err := rfw.authorizer.AuthorizeWithJWTClaims(
			rfw.request.Context(),
			authorizers.MCPFeatureResource,
			authorizers.MCPOperationRead,
			uriTemplates[i],
			nil,
		)
		if err != nil {
			slog.Warn("Authorization check failed for resource template, skipping",
				"resourceTemplate", uriTemplates[i], "error", err)
			continue
		}

		if authorized {
			filteredTemplates = append(filteredTemplates, resourceTemplate)
		} else {
			slog.Debug("Resource template denied by authorization policy",
				"resourceTemplate", uriTemplates[i])
		}
	}

	if denied := len(resourceTemplates) - len(filteredTemplates); denied > 0 {
		slog.Debug("Authorization policy filtered resource templates",
			"total", len(resourceTemplates), "allowed", len(filteredTemplates), "denied", denied)
	}

	filteredTemplatesData, err := json.Marshal(filteredTemplates)
	if err != nil {
		return nil, err
	}
	result["resourceTemplates"] = filteredTemplatesData
	result["cacheScope"] = json.RawMessage(`"private"`)
	result["ttlMs"] = json.RawMessage(`0`)

	filteredResultData, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}

	return &jsonrpc2.Response{
		ID:     response.ID,
		Result: json.RawMessage(filteredResultData),
	}, nil
}

// decodeResourceTemplatesListResult validates security-sensitive list and
// descriptor members before authorization while retaining raw descriptors and
// result extensions for the filtered response.
func decodeResourceTemplatesListResult(
	data json.RawMessage,
) (map[string]json.RawMessage, []json.RawMessage, []string, error) {
	members, err := mcpparser.DecodeJSONObjectMembers(data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decoding resource templates list response: %w", err)
	}
	result := make(map[string]json.RawMessage, len(members)+2)
	for _, member := range members {
		result[member.Name] = member.Value
	}

	rawTemplates, ok, err := mcpparser.UniqueCanonicalMember(members, "resourceTemplates")
	if err != nil {
		return nil, nil, nil, err
	}
	if !ok {
		return nil, nil, nil, errors.New("resource templates list result is missing resourceTemplates")
	}
	if _, _, err := mcpparser.UniqueCanonicalMember(members, "cacheScope"); err != nil {
		return nil, nil, nil, err
	}
	if _, _, err := mcpparser.UniqueCanonicalMember(members, "ttlMs"); err != nil {
		return nil, nil, nil, err
	}

	var resourceTemplates []json.RawMessage
	if err := json.Unmarshal(rawTemplates, &resourceTemplates); err != nil {
		return nil, nil, nil, fmt.Errorf("decoding resourceTemplates: %w", err)
	}
	if resourceTemplates == nil {
		return nil, nil, nil, errors.New("resourceTemplates must be an array")
	}
	uriTemplates, err := decodeResourceTemplateURIs(resourceTemplates)
	if err != nil {
		return nil, nil, nil, err
	}
	return result, resourceTemplates, uriTemplates, nil
}

// validateListResult rejects malformed list results and ambiguous spellings
// of the fields used to decide authorization. encoding/json otherwise accepts
// case-folded aliases and resolves duplicate members using the last value,
// which could make authorization inspect a different list or identifier than
// a client consuming the response.
func validateListResult(data json.RawMessage, listField, identifierField string) error {
	_, _, err := decodeListResult(data, listField, identifierField)
	return err
}

// decodeListResult applies validateListResult's checks and returns the
// result's members in their original order along with the raw list items, so
// a filter can drop items without re-encoding anything else in the result.
func decodeListResult(
	data json.RawMessage,
	listField, identifierField string,
) ([]mcpparser.JSONObjectMember, []json.RawMessage, error) {
	members, err := mcpparser.DecodeJSONObjectMembers(data)
	if err != nil {
		return nil, nil, err
	}
	rawItems, ok, err := mcpparser.UniqueCanonicalMember(members, listField)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, fmt.Errorf("result is missing %q", listField)
	}

	var items []json.RawMessage
	if err := json.Unmarshal(rawItems, &items); err != nil {
		return nil, nil, fmt.Errorf("decoding %s: %w", listField, err)
	}
	if items == nil {
		return nil, nil, fmt.Errorf("field %q must be an array", listField)
	}
	for i, item := range items {
		itemMembers, err := mcpparser.DecodeJSONObjectMembers(item)
		if err != nil {
			return nil, nil, fmt.Errorf("decoding %s item at index %d: %w", listField, i, err)
		}
		rawIdentifier, ok, err := mcpparser.UniqueCanonicalMember(itemMembers, identifierField)
		if err != nil {
			return nil, nil, fmt.Errorf("%s item at index %d: %w", listField, i, err)
		}
		if !ok {
			return nil, nil, fmt.Errorf("%s item at index %d is missing %q", listField, i, identifierField)
		}
		var identifier *string
		if err := json.Unmarshal(rawIdentifier, &identifier); err != nil {
			return nil, nil, fmt.Errorf("%s item at index %d has an invalid %s: %w", listField, i, identifierField, err)
		}
		if identifier == nil {
			return nil, nil, fmt.Errorf("%s item at index %d is missing a string %s", listField, i, identifierField)
		}
	}
	return members, items, nil
}

// decodeResourceTemplateURIs validates every descriptor before any
// authorization calls. The caller separately retains the original RawMessages
// so standard fields and backend extensions survive filtering unchanged.
func decodeResourceTemplateURIs(resourceTemplates []json.RawMessage) ([]string, error) {
	uriTemplates := make([]string, len(resourceTemplates))
	for i, rawTemplate := range resourceTemplates {
		descriptorMembers, err := mcpparser.DecodeJSONObjectMembers(rawTemplate)
		if err != nil {
			return nil, fmt.Errorf("decoding resource template at index %d: %w", i, err)
		}
		rawURITemplate, ok, err := mcpparser.UniqueCanonicalMember(descriptorMembers, "uriTemplate")
		if err != nil {
			return nil, fmt.Errorf("resource template at index %d: %w", i, err)
		}
		if !ok {
			return nil, fmt.Errorf("resource template at index %d is missing a string uriTemplate", i)
		}
		var uriTemplate *string
		if err := json.Unmarshal(rawURITemplate, &uriTemplate); err != nil {
			return nil, fmt.Errorf("resource template at index %d has an invalid uriTemplate: %w", i, err)
		}
		if uriTemplate == nil {
			return nil, fmt.Errorf("resource template at index %d is missing a string uriTemplate", i)
		}
		uriTemplates[i] = *uriTemplate
	}
	return uriTemplates, nil
}

// jsonMemberNames returns the object member names that encoding/json matches
// to the fields of the struct type t: each field's json tag name, else its Go
// field name, skipping unexported fields and fields tagged "-", with the fields
// of untagged embedded structs promoted. It does not apply encoding/json's
// fallback for invalid tag names or its precedence rules for conflicting
// names, so it suits only struct types that use neither, such as
// mcp.ToolAnnotation.
func jsonMemberNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		field := t.Field(i)
		tag := field.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		fieldType := field.Type
		if fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		if field.Anonymous && name == "" && fieldType.Kind() == reflect.Struct {
			names = append(names, jsonMemberNames(fieldType)...)
			continue
		}
		if !field.IsExported() {
			continue
		}
		if name == "" {
			name = field.Name
		}
		names = append(names, name)
	}
	return names
}

// filterSkillsResponse filters skills/list entries by get_skill authorization.
// It retains each permitted entry as its original JSON value and preserves all
// result-level fields, including SEP extension fields the proxy does not own.
func (rfw *ResponseFilteringWriter) filterSkillsResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	if err := validateListResult(response.Result, "skills", "uri"); err != nil {
		return nil, fmt.Errorf("validating skills list response: %w", err)
	}

	var result map[string]json.RawMessage
	if err := json.Unmarshal(response.Result, &result); err != nil {
		return nil, fmt.Errorf("decoding skills list response: %w", err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(result["skills"], &entries); err != nil {
		return nil, fmt.Errorf("decoding skills: %w", err)
	}

	permitted := make([]json.RawMessage, 0, len(entries))
	for _, entry := range entries {
		var skill struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(entry, &skill); err != nil {
			return nil, fmt.Errorf("decoding skill entry: %w", err)
		}
		if skill.URI == "" {
			return nil, errors.New("skill entry has an empty uri")
		}
		authorized, err := rfw.authorizer.AuthorizeWithJWTClaims(
			rfw.request.Context(), authorizers.MCPFeatureSkill, authorizers.MCPOperationGet, skill.URI, nil,
		)
		if err != nil {
			slog.Warn("authorization check failed for skill, skipping", "uri", skill.URI, "error", err)
			continue
		}
		if authorized {
			permitted = append(permitted, entry)
		}
	}

	filteredSkills, err := json.Marshal(permitted)
	if err != nil {
		return nil, fmt.Errorf("encoding filtered skills: %w", err)
	}
	result["skills"] = filteredSkills
	filteredResult, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("encoding filtered skills list result: %w", err)
	}
	return &jsonrpc2.Response{ID: response.ID, Result: json.RawMessage(filteredResult)}, nil
}

// filterEventsResponse filters events/list entries by subscribe_event
// authorization: an event type is listed only when the caller may receive it.
// Like the tools, prompts, and resources lists, the permitted entries keep the
// backend's raw descriptors and every other result member is preserved.
func (rfw *ResponseFilteringWriter) filterEventsResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	members, rawEvents, err := decodeFilterableListResult(response.Result, "events", "name")
	if err != nil {
		return nil, fmt.Errorf("validating events list response: %w", err)
	}

	permitted := make([]json.RawMessage, 0, len(rawEvents))
	for _, raw := range rawEvents {
		var event struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &event); err != nil {
			return nil, fmt.Errorf("decoding event entry: %w", err)
		}
		// An empty name is never authorized: a policy that does not name the
		// event could otherwise permit it.
		if event.Name == "" {
			continue
		}
		authorized, err := rfw.authorizer.AuthorizeWithJWTClaims(
			rfw.request.Context(), authorizers.MCPFeatureEvent, authorizers.MCPOperationSubscribe, event.Name, nil,
		)
		if err != nil {
			slog.Warn("authorization check failed for event, skipping", "event", event.Name, "error", err)
			continue
		}
		if authorized {
			permitted = append(permitted, raw)
		}
	}

	if denied := len(rawEvents) - len(permitted); denied > 0 {
		slog.Debug("Authorization policy filtered events",
			"total", len(rawEvents), "allowed", len(permitted), "denied", denied)
	}

	return filteredListResponse(response.ID, members, "events", permitted)
}

// errorResponseBody logs the full filtering error server-side and encodes a
// JSON-RPC error response carrying a deliberately generic client-visible
// message: err can originate in policy evaluation and name tools or resources,
// so security.md forbids returning it verbatim (#6066). Both transports build
// their body here, so neither can leak it. id is echoed so the client can
// correlate the error with its request.
func (rfw *ResponseFilteringWriter) errorResponseBody(id jsonrpc2.ID, err error) []byte {
	if rfw.streamWarn {
		slog.Warn("error filtering response", "method", rfw.method, "error", err)
	} else {
		slog.Error("error filtering response", "method", rfw.method, "error", err)
	}
	return encodeErrorBody(id)
}

// encodeErrorBody encodes the generic JSON-RPC internal error without logging.
// Callers that have already reported the reason themselves use this, so one
// rejection does not produce two log lines describing it.
func encodeErrorBody(id jsonrpc2.ID) []byte {
	errorResponse := &jsonrpc2.Response{
		ID:    id,
		Error: jsonrpc2.NewError(mcpparser.CodeInternalError, "internal error"),
	}

	body, encErr := jsonrpc2.EncodeMessage(errorResponse)
	if encErr != nil {
		// Unreachable in practice: errorResponse is always a well-formed
		// jsonrpc2.Response built from a valid ID and message above. Fall back
		// to a hardcoded valid JSON-RPC error body rather than writing nothing.
		slog.Error("failed to encode JSON-RPC error response", "error", encErr)
		return fmt.Appendf(nil, `{"jsonrpc":"2.0","error":{"code":%d,"message":"internal error"}}`,
			mcpparser.CodeInternalError)
	}
	return body
}

// writeErrorResponse writes an error response for the application/json path.
// The head is not committed yet (Flush does not commit for a filtered method),
// so the 500 reaches the client. The error replaces the backend's body, so the
// head is relabeled as JSON (relabelAsJSON).
//
// The SSE path must NOT use this: one event's failure must not replace the
// whole stream, and processSSEResponse has already committed the status by the
// time it resolves an event. There a filtering failure instead becomes the
// replacement payload of the event's data: line (see filterSSEEventData),
// written through processSSEResponse's normal line writer alongside every other
// line.
func (rfw *ResponseFilteringWriter) writeErrorResponse(id jsonrpc2.ID, err error) error {
	rfw.relabelAsJSON()
	rfw.ResponseWriter.WriteHeader(http.StatusInternalServerError)
	_, writeErr := rfw.ResponseWriter.Write(rfw.errorResponseBody(id, err))
	return writeErr
}

// requestID recovers the JSON-RPC id of the original request so an error
// response written mid-filtering can still be correlated by the client.
// Falls back to an empty jsonrpc2.ID (which EncodeMessage omits from the
// wire entirely) if the request was never parsed or its id doesn't convert.
func (rfw *ResponseFilteringWriter) requestID() jsonrpc2.ID {
	parsed := mcpparser.GetParsedMCPRequest(rfw.request.Context())
	if parsed == nil {
		return jsonrpc2.ID{}
	}
	id, err := mcpparser.ConvertToJSONRPC2ID(parsed.ID)
	if err != nil {
		return jsonrpc2.ID{}
	}
	return id
}

// filterFindToolResponse filters the tools list embedded in a find_tool tools/call
// response. Successful output must have exactly one text content item containing a
// JSON-encoded optimizer.FindToolOutput. Modern responses may repeat that output in
// structuredContent; when present, both representations must agree.
func (rfw *ResponseFilteringWriter) filterFindToolResponse(response *jsonrpc2.Response) (*jsonrpc2.Response, error) {
	callResult, err := decodeFindToolCallResult(response.Result)
	if err != nil {
		return nil, fmt.Errorf("validating find_tool response: %w", err)
	}

	if callResult.isError {
		if len(callResult.outputs) != 0 || callResult.structuredContent != nil {
			return nil, errors.New("find_tool error result carried output")
		}
		return response, nil
	}
	if len(callResult.content) != 1 {
		return nil, fmt.Errorf("find_tool result must contain exactly one content item, got %d", len(callResult.content))
	}
	if len(callResult.outputs) != 1 {
		return nil, fmt.Errorf("find_tool result must contain exactly one text output, got %d", len(callResult.outputs))
	}

	textOutput := callResult.outputs[0]
	if callResult.structuredContent != nil {
		equivalent, err := equivalentJSONValues(textOutput.rawOutput, callResult.structuredContent.rawOutput)
		if err != nil {
			return nil, fmt.Errorf("comparing find_tool output representations: %w", err)
		}
		if !equivalent {
			return nil, errors.New("find_tool text and structured outputs differ")
		}
	}

	// Populate annotation cache before filtering, mirroring filterToolsResponse.
	// Subsequent call_tool requests use these annotations for Cedar when-clause evaluation
	// (e.g. resource.readOnlyHint). The cache is populated from the unfiltered list so
	// that annotations are available even for tools that Cedar will deny. An answer
	// recognized by shape alone may be another tool's output, so it does not write it.
	if !rfw.findToolByShape && rfw.annotationCache != nil {
		rfw.annotationCache.SetFromToolsList(textOutput.output.Tools)
	}

	authorizedIndexes := authorizedToolIndexes(rfw.request.Context(), rfw.authorizer, textOutput.output.Tools)

	filteredResult, err := callResult.withFilteredToolIndexes(authorizedIndexes)
	if err != nil {
		return nil, fmt.Errorf("re-encoding call result: %w", err)
	}

	return &jsonrpc2.Response{
		ID:     response.ID,
		Result: json.RawMessage(filteredResult),
	}, nil
}

type findToolOutputCarrier struct {
	contentIndex   int
	contentMembers []mcpparser.JSONObjectMember
	rawOutput      json.RawMessage
	outputMembers  []mcpparser.JSONObjectMember
	rawTools       []json.RawMessage
	output         optimizer.FindToolOutput
}

type decodedFindToolCallResult struct {
	members           []mcpparser.JSONObjectMember
	content           []json.RawMessage
	isError           bool
	outputs           []findToolOutputCarrier
	structuredContent *findToolOutputCarrier
}

type findToolCallResultEnvelope struct {
	members       []mcpparser.JSONObjectMember
	content       []json.RawMessage
	isError       bool
	rawStructured json.RawMessage
	hasStructured bool
}

// decodeFindToolCallResult validates every output representation before any
// authorization or cache mutation while retaining raw metadata and extensions.
func decodeFindToolCallResult(data json.RawMessage) (*decodedFindToolCallResult, error) {
	envelope, err := decodeFindToolCallResultEnvelope(data)
	if err != nil {
		return nil, err
	}

	decoded := &decodedFindToolCallResult{
		members: envelope.members,
		content: envelope.content,
		isError: envelope.isError,
		outputs: make([]findToolOutputCarrier, 0, 1),
	}
	for i, item := range envelope.content {
		carrier, ok, err := decodeFindToolTextContent(i, item)
		if err != nil {
			return nil, err
		}
		if ok {
			decoded.outputs = append(decoded.outputs, *carrier)
		}
	}

	if envelope.hasStructured {
		carrier, ok, err := decodeFindToolOutput(envelope.rawStructured)
		if err != nil {
			return nil, fmt.Errorf("decoding find_tool structuredContent: %w", err)
		}
		if !ok {
			if !envelope.isError {
				return nil, errors.New("find_tool structuredContent is missing tools")
			}
			return decoded, nil
		}
		decoded.structuredContent = carrier
	}

	return decoded, nil
}

func decodeFindToolCallResultEnvelope(data json.RawMessage) (*findToolCallResultEnvelope, error) {
	members, err := mcpparser.DecodeJSONObjectMembers(data)
	if err != nil {
		return nil, err
	}

	rawContent, ok, err := mcpparser.UniqueCanonicalMember(members, "content")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("find_tool result is missing content")
	}
	rawIsError, hasIsError, err := mcpparser.UniqueCanonicalMember(members, "isError")
	if err != nil {
		return nil, err
	}
	rawStructured, hasStructured, err := mcpparser.UniqueCanonicalMember(members, "structuredContent")
	if err != nil {
		return nil, err
	}

	var content []json.RawMessage
	if err := json.Unmarshal(rawContent, &content); err != nil {
		return nil, fmt.Errorf("decoding find_tool content: %w", err)
	}
	if content == nil {
		return nil, errors.New("find_tool content must be an array")
	}

	isError := false
	if hasIsError {
		var value *bool
		if err := json.Unmarshal(rawIsError, &value); err != nil {
			return nil, fmt.Errorf("decoding find_tool isError: %w", err)
		}
		if value == nil {
			return nil, errors.New("find_tool isError must be a boolean")
		}
		isError = *value
	}

	return &findToolCallResultEnvelope{
		members:       members,
		content:       content,
		isError:       isError,
		rawStructured: rawStructured,
		hasStructured: hasStructured,
	}, nil
}

func decodeFindToolTextContent(index int, data json.RawMessage) (*findToolOutputCarrier, bool, error) {
	members, err := mcpparser.DecodeJSONObjectMembers(data)
	if err != nil {
		return nil, false, fmt.Errorf("decoding find_tool content at index %d: %w", index, err)
	}
	rawType, ok, err := mcpparser.UniqueCanonicalMember(members, "type")
	if err != nil {
		return nil, false, fmt.Errorf("find_tool content at index %d: %w", index, err)
	}
	if !ok {
		return nil, false, fmt.Errorf("find_tool content at index %d is missing type", index)
	}
	var contentType *string
	if err := json.Unmarshal(rawType, &contentType); err != nil || contentType == nil {
		return nil, false, fmt.Errorf("find_tool content at index %d has an invalid type", index)
	}
	if *contentType != "text" {
		return nil, false, nil
	}

	rawText, ok, err := mcpparser.UniqueCanonicalMember(members, "text")
	if err != nil {
		return nil, false, fmt.Errorf("find_tool text content at index %d: %w", index, err)
	}
	if !ok {
		return nil, false, fmt.Errorf("find_tool text content at index %d is missing text", index)
	}
	var text *string
	if err := json.Unmarshal(rawText, &text); err != nil || text == nil {
		return nil, false, fmt.Errorf("find_tool text content at index %d has invalid text", index)
	}

	carrier, isOutput, err := decodeFindToolOutput(json.RawMessage(*text))
	if err != nil {
		return nil, false, fmt.Errorf("decoding find_tool text content at index %d: %w", index, err)
	}
	if !isOutput {
		return nil, false, nil
	}
	carrier.contentIndex = index
	carrier.contentMembers = members
	return carrier, true, nil
}

// decodeFindToolOutput returns ok=false for ancillary text that is not a JSON
// object or does not contain a tools member. A tools-bearing object is always
// validated strictly and decoded into the concrete output type.
func decodeFindToolOutput(data json.RawMessage) (*findToolOutputCarrier, bool, error) {
	members, err := mcpparser.DecodeJSONObjectMembers(data)
	if err != nil {
		if trimmed := bytes.TrimSpace(data); len(trimmed) != 0 && trimmed[0] == '{' {
			return nil, false, fmt.Errorf("decoding tools-bearing object: %w", err)
		}
		return nil, false, nil
	}
	rawToolsValue, ok, err := mcpparser.UniqueCanonicalMember(members, "tools")
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	if err := validateListResult(data, "tools", "name"); err != nil {
		return nil, false, err
	}
	var rawTools []json.RawMessage
	if err := json.Unmarshal(rawToolsValue, &rawTools); err != nil {
		return nil, false, fmt.Errorf("decoding raw find_tool tools: %w", err)
	}
	if err := validateToolAnnotations(rawTools); err != nil {
		return nil, false, err
	}

	var output optimizer.FindToolOutput
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, false, fmt.Errorf("decoding typed find_tool output: %w", err)
	}
	return &findToolOutputCarrier{
		rawOutput:     data,
		outputMembers: members,
		rawTools:      rawTools,
		output:        output,
	}, true, nil
}

func equivalentJSONValues(left, right json.RawMessage) (bool, error) {
	var leftValue any
	leftDecoder := json.NewDecoder(bytes.NewReader(left))
	leftDecoder.UseNumber()
	if err := leftDecoder.Decode(&leftValue); err != nil {
		return false, err
	}
	var rightValue any
	rightDecoder := json.NewDecoder(bytes.NewReader(right))
	rightDecoder.UseNumber()
	if err := rightDecoder.Decode(&rightValue); err != nil {
		return false, err
	}
	return reflect.DeepEqual(leftValue, rightValue), nil
}

func (result *decodedFindToolCallResult) withFilteredToolIndexes(indexes []int) ([]byte, error) {
	textCarrier := result.outputs[0]
	filteredTextOutput, err := textCarrier.withFilteredToolIndexes(indexes)
	if err != nil {
		return nil, err
	}
	textValue, err := json.Marshal(string(filteredTextOutput))
	if err != nil {
		return nil, err
	}
	filteredTextContent, err := mcpparser.EncodeJSONObjectMembers(
		nil,
		textCarrier.contentMembers,
		map[string]json.RawMessage{"text": textValue},
	)
	if err != nil {
		return nil, err
	}
	result.content[textCarrier.contentIndex] = filteredTextContent

	filteredContent, err := json.Marshal(result.content)
	if err != nil {
		return nil, err
	}
	replacements := map[string]json.RawMessage{"content": filteredContent}
	if result.structuredContent != nil {
		filteredStructuredOutput, err := result.structuredContent.withFilteredToolIndexes(indexes)
		if err != nil {
			return nil, err
		}
		replacements["structuredContent"] = filteredStructuredOutput
	}
	return mcpparser.EncodeJSONObjectMembers(nil, result.members, replacements)
}

func (carrier *findToolOutputCarrier) withFilteredToolIndexes(indexes []int) ([]byte, error) {
	filteredTools := make([]json.RawMessage, 0, len(indexes))
	for _, index := range indexes {
		if index < 0 || index >= len(carrier.rawTools) {
			return nil, fmt.Errorf("authorized tool index %d is out of range", index)
		}
		filteredTools = append(filteredTools, carrier.rawTools[index])
	}
	return mcpparser.EncodeJSONObjectMembers(
		nil,
		carrier.outputMembers,
		map[string]json.RawMessage{"tools": mcpparser.EncodeJSONArrayValues(nil, filteredTools)},
	)
}

// processSSELines is the one place that splits lines into events. It hands each
// event's lines to resolve and keeps the blank separators. A line is blank once
// its trailing CR is ignored, so a CRLF blank line still separates events.
// Both the GET stream and the POST path use it.
func processSSELines(lines []sseLine, resolve func([]sseLine) []sseLine) []sseLine {
	var out []sseLine
	var event []sseLine
	for _, l := range lines {
		if len(bytes.TrimRight(l.text, "\r")) == 0 {
			out = append(out, resolve(event)...)
			out = append(out, l)
			event = nil
			continue
		}
		event = append(event, l)
	}
	// A trailing event with no closing blank line is still dispatched by the
	// go-sdk client (see mcp/event.go's yieldEvent, called once more after its
	// read loop hits EOF), so it is resolved too.
	return append(out, resolve(event)...)
}

// mayCarryResult reports whether a payload that is not a clean Response may still
// carry a result. carriesResult reads JSON values with encoding/json, which stops at
// its nesting cap, so a result nested deeper is invisible to it. An undecodable
// payload that names "result" anywhere is therefore treated as carrying one.
func mayCarryResult(payload []byte, dataValues [][]byte, decodeErr error) bool {
	if carriesResult(payload) || anyValueCarriesResult(dataValues) {
		return true
	}
	return decodeErr != nil && namesResultKey(payload)
}

// namesResultKey reports whether an object key in payload is "result" in any spelling,
// including JSON escapes such as "result". It reads keys without parsing values, so
// it still works on a payload the JSON decoder cannot read, such as one nested past its
// depth cap.
func namesResultKey(payload []byte) bool {
	for i := 0; i < len(payload); i++ {
		if payload[i] != '"' {
			continue
		}
		end := closingQuote(payload, i)
		if end < 0 {
			return false
		}
		if key, ok := decodedKey(payload[i : end+1]); ok && strings.EqualFold(key, "result") &&
			bytes.HasPrefix(bytes.TrimLeft(payload[end+1:], " \t\r\n"), []byte(":")) {
			return true
		}
		i = end
	}
	return false
}

// decodedKey returns the text of a JSON string token, with its escapes decoded.
func decodedKey(token []byte) (string, bool) {
	var s string
	if json.Unmarshal(token, &s) != nil {
		return "", false
	}
	return s, true
}

// anyValueCarriesResult reports whether any single data value carries a result.
func anyValueCarriesResult(dataValues [][]byte) bool {
	for _, v := range dataValues {
		if carriesResult(v) {
			return true
		}
	}
	return false
}

// parseSSELines splits raw on LF, keeping each line's terminator.
func parseSSELines(raw []byte) []sseLine {
	var lines []sseLine
	for len(raw) > 0 {
		idx := bytes.IndexByte(raw, '\n')
		if idx == -1 {
			lines = append(lines, sseLine{text: raw})
			break
		}
		lines = append(lines, sseLine{text: raw[:idx], term: raw[idx : idx+1]})
		raw = raw[idx+1:]
	}
	return lines
}

// topLevelID reads the "id" member of the top-level JSON object in payload, for a frame
// that encoding/json cannot decode (for example one nested past its depth cap). It skips
// nested values and strings without parsing them, and returns an empty id when no scalar
// id is found.
func topLevelID(payload []byte) jsonrpc2.ID {
	depth := 0
	for i := 0; i < len(payload); i++ {
		switch payload[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case '"':
			end := closingQuote(payload, i)
			if end < 0 {
				return jsonrpc2.ID{}
			}
			if key, ok := decodedKey(payload[i : end+1]); ok && depth == 1 && key == "id" {
				if id, ok := idValue(payload[end+1:]); ok {
					return id
				}
			}
			i = end
		}
	}
	return jsonrpc2.ID{}
}

// closingQuote returns the index of the quote that closes the string opened at start, or -1.
func closingQuote(b []byte, start int) int {
	for i := start + 1; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// idValue parses the scalar id that follows an "id" key: a colon, then a string or number.
func idValue(rest []byte) (jsonrpc2.ID, bool) {
	rest = bytes.TrimLeft(rest, " \t\r\n")
	if len(rest) == 0 || rest[0] != ':' {
		return jsonrpc2.ID{}, false
	}
	value := bytes.TrimLeft(rest[1:], " \t\r\n")
	if len(value) == 0 || (value[0] != '"' && value[0] != '-' && (value[0] < '0' || value[0] > '9')) {
		return jsonrpc2.ID{}, false
	}
	var raw json.RawMessage
	if json.NewDecoder(bytes.NewReader(value)).Decode(&raw) != nil {
		return jsonrpc2.ID{}, false
	}
	// jsonrpc2.ID has no exported fields, so build it from the decoded scalar.
	if value[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return jsonrpc2.ID{}, false
		}
		return jsonrpc2.StringID(s), true
	}
	var n int64
	if json.Unmarshal(raw, &n) != nil {
		return jsonrpc2.ID{}, false
	}
	return jsonrpc2.Int64ID(n), true
}
