// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

// Standard JSON-RPC 2.0 reserved error codes (spec-fixed, never change). Kept
// as a local block, used by both this file and modern_envelope.go's
// writeModernError status mapping, rather than imported from mcpcompat (which
// defines equivalents like mcp.METHOD_NOT_FOUND): mcpcompat is the SDK's
// wire-protocol vocabulary, while the Modern vMCP layer already sources its
// own codes from two other places -- mcpparser.JSONRPCCodeDenied (403, shared
// with the Legacy call gate) and the classifier's app-space -3202x codes.
// Pulling these four from mcpcompat too would split one small, unchanging set
// of constants across three packages for no benefit.
const (
	jsonRPCCodeInvalidRequest = -32600
	jsonRPCCodeMethodNotFound = -32601
	jsonRPCCodeInvalidParams  = -32602
	jsonRPCCodeInternalError  = -32603
)

// dispatchModern serves a single MCP 2026-07-28 ("Modern") stateless request
// by dispatching directly to the stateless vMCP core, bypassing the SDK
// Serve/session layer entirely. classifyingHandler routes here for every
// well-formed Modern request.
//
// Because this path bypasses the SDK server, it re-homes the SDK's
// pre-dispatch authorization gate itself (see the per-method blocks below) --
// mirroring authzCallGate exactly, including its fail-open posture on
// non-authorization Check* errors. Do not add a case here without also
// deciding its gating: an ungated write would let a Cedar-denied call reach a
// backend.
func (s *Server) dispatchModern(w http.ResponseWriter, r *http.Request, parsed *mcpparser.ParsedMCPRequest) {
	// A notification (no id) MUST get 202 with no body and no dispatch, per the
	// Streamable HTTP spec's handling of a POST body containing only
	// responses/notifications. parser.go's real parse path sets IsRequest true
	// for every decoded jsonrpc2.Request -- calls AND notifications alike -- so
	// IsRequest cannot distinguish them; absent id (nil) is the actual
	// notification signal (parseMCPRequest leaves ParsedMCPRequest.ID nil when
	// the JSON-RPC id is absent).
	if parsed.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Defensive/unreachable today -- ParsingMiddleware rejects a
	// JSON-RPC batch (leading '[') with HTTP 400 / -32600 before a
	// ParsedMCPRequest is ever built (parser.go's IsBatchRequest check, ~line
	// 119), so dispatchModern never sees one and IsBatch is hardcoded false
	// (parser.go ~line 61-65). This also closes the batch blind spot
	// call_gate.go used to document. Do not build batch parsing here; this
	// guard is just a backstop if the parser ever stops rejecting batches
	// upstream.
	if parsed.IsBatch {
		writeModernError(w, parsed.ID, jsonRPCCodeInvalidRequest, "batch requests are not supported")
		return
	}

	ctx := r.Context()
	// Sanctioned transport-boundary identity read (matches authzCallGate and
	// every Serve-path handler). ctx itself is passed unmodified into every
	// core.* call below: the stateless backend client reads forwarded headers
	// off this exact context per call, so detaching or wrapping it would
	// silently break forwarded-header backend auth.
	identity, _ := auth.IdentityFromContext(ctx)

	switch parsed.Method {
	case "tools/list":
		s.dispatchModernToolsList(ctx, w, parsed, identity)
	case "resources/list":
		s.dispatchModernResourcesList(ctx, w, parsed, identity)
	case "resources/templates/list":
		s.dispatchModernResourceTemplatesList(ctx, w, parsed, identity)
	case "prompts/list":
		s.dispatchModernPromptsList(ctx, w, parsed, identity)
	case methodServerDiscover:
		s.dispatchModernDiscover(ctx, w, parsed, identity)
	case "tools/call":
		// Checked here rather than in dispatchModernToolCall because the check
		// needs the request headers; a non-object arguments shape is left to
		// dispatchModernToolCall's own -32602.
		if !hasNonObjectArguments(parsed.Params) {
			if err := s.checkModernParamHeaders(ctx, r.Header, parsed, identity); err != nil {
				mcpparser.WriteClassificationError(w, parsed.ID, err)
				return
			}
		}
		s.dispatchModernToolCall(ctx, w, parsed, identity)
	case "resources/read":
		s.dispatchModernResourceRead(ctx, w, parsed, identity)
	case "prompts/get":
		s.dispatchModernPromptGet(ctx, w, parsed, identity)
	case "completion/complete":
		s.dispatchModernComplete(ctx, w, parsed, identity)
	case methodSubscriptionsListen:
		// Ungated, same bucket as the list verbs and discover -- see
		// dispatchModernSubscriptionsListen for why, and for the one future
		// change that would require gating it.
		s.dispatchModernSubscriptionsListen(ctx, w, parsed, identity)
	case "ping":
		// ping does NOT exist in 2026-07-28: it appears nowhere in the final
		// schema, and go-sdk removes it for this revision, answering
		// -32601. So answering it at all is deliberate LENIENCY toward a client
		// that pings anyway, not spec conformance -- an earlier version of this
		// comment claimed the latter, which was wrong twice over: the method is
		// gone, and the bare {} below omits `resultType`, which the 2026-07-28
		// schema's Result MUSTs on every result ("Servers implementing this
		// protocol version MUST include this field").
		//
		// Kept as-is rather than switched to -32601 because that is a behavior
		// change to a pre-existing path, out of scope for the change that
		// introduced this comment fix. It is inert in practice: a go-sdk Modern
		// client never pings (startKeepalive sits past an early return), so
		// nothing observable depends on either answer today. If you are here to
		// tighten it, -32601 is the conformant answer.
		//
		// It is ungated (unauthenticated liveness, same bucket as initialize --
		// no Check*). Do not route it through the envelope builders above: they
		// would stamp resultType and _meta.serverInfo, which the Legacy SDK path
		// does not do for ping either (annotateServerInfo and
		// setCompleteResultType both early-return for it, go-sdk
		// server.go:1929-1945,1992), so the bare {} at least keeps the two paths
		// answering alike.
		writeModernResult(w, parsed.ID, struct{}{})
	default:
		writeModernError(w, parsed.ID, jsonRPCCodeMethodNotFound, "method not found")
	}
}

// The four list-dispatch helpers below (tools/list, resources/list,
// resources/templates/list, prompts/list) each page the full
// admission-filtered set from the matching core.List* through paginateModern,
// emitting a nextCursor while items remain. The cursor is stateless keyset
// pagination over the aggregated ordering -- see modern_pagination.go for the
// wire contract and why a self-describing cursor is what a sessionless
// revision requires. This is unrelated to the aggregator's UPSTREAM
// cursor-following for internal discovery (#5851); that's a different layer.
//
// A List*/Discover failure logs the full error server-side and returns a
// generic -32603 message to the client (writeModernListError below): unlike
// the call/read/get verbs, these errors come from aggregation and routing
// plumbing (backend IDs, upstream addressing), and security.md forbids
// leaking that detail to callers. An invalid CURSOR is the exception: it is
// caller input rather than a server-side fault, so writeModernPageError maps
// it to -32602 instead.
func (s *Server) dispatchModernToolsList(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	tools, err := s.core.ListTools(ctx, identity)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	cursor, err := modernRequestCursor(parsed.Params)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	page, next, err := paginateModern(tools, func(t vmcp.Tool) string { return t.Name },
		cursorKindTools, cursor)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	result, err := newModernToolsList(page, s.config.Name, s.config.Version, next)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	for i := range result.Tools {
		s.annotateScopeTool(&result.Tools[i])
	}
	writeModernResult(w, parsed.ID, result)
}

func (s *Server) dispatchModernResourcesList(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	resources, err := s.core.ListResources(ctx, identity)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	cursor, err := modernRequestCursor(parsed.Params)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	page, next, err := paginateModern(resources, func(r vmcp.Resource) string { return r.URI },
		cursorKindResources, cursor)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	writeModernResult(w, parsed.ID, newModernResourcesList(page, s.config.Name, s.config.Version, next))
}

func (s *Server) dispatchModernResourceTemplatesList(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	templates, err := s.core.ListResourceTemplates(ctx, identity)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	cursor, err := modernRequestCursor(parsed.Params)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	page, next, err := paginateModern(templates, func(t vmcp.ResourceTemplate) string { return t.URITemplate },
		cursorKindResourceTemplates, cursor)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	writeModernResult(w, parsed.ID, newModernResourceTemplatesList(page, s.config.Name, s.config.Version, next))
}

func (s *Server) dispatchModernPromptsList(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	prompts, err := s.core.ListPrompts(ctx, identity)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	cursor, err := modernRequestCursor(parsed.Params)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	page, next, err := paginateModern(prompts, func(p vmcp.Prompt) string { return p.Name },
		cursorKindPrompts, cursor)
	if err != nil {
		writeModernPageError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	writeModernResult(w, parsed.ID, newModernPromptsList(page, s.config.Name, s.config.Version, next))
}

// dispatchModernDiscover serves server/discover, Modern's replacement for
// initialize+capability negotiation, as a post-admission capability-flags
// envelope: it calls core.Discover, which applies the same admission-filtered
// code paths the four list verbs use and collapses each to presence/absence,
// returning NO descriptor arrays -- so the response reflects only what this
// identity may reach (ListBackends's filterUnauthorized=true is the existing
// post-admission-presence precedent, core_vmcp.go:446). Like the list verbs,
// this is ungated: there is no separate Check* for discover, since it leaks
// no more than tools/list already does.
//
// This derives the view ONCE per call via core.Discover (calling ListTools/
// ListResources/ListResourceTemplates/ListPrompts independently here used to
// cost four fan-outs -- and those four weren't even a consistent snapshot of
// the aggregated view). The aggregator server.New installs caches that view
// per identity for 30s, keyed on the session binding, platform user ID,
// forwarded headers and backend IDs; an identity that cannot be bound is
// swept on every call (#5761).
func (s *Server) dispatchModernDiscover(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	caps, err := s.core.Discover(ctx, identity)
	if err != nil {
		writeModernListError(ctx, w, parsed.ID, parsed.Method, err)
		return
	}
	result := newModernDiscover(
		caps.HasTools, caps.HasResources, caps.HasResourceTemplates, caps.HasPrompts,
		s.config.Name, s.config.Version,
	)
	writeModernResult(w, parsed.ID, result)
}

// dispatchModernToolCall re-homes authzCallGate's tools/call branch plus the
// post-dispatch TOCTOU reclassification (see writeModernDispatchError).
func (s *Server) dispatchModernToolCall(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	if hasNonObjectArguments(parsed.Params) {
		writeModernError(w, parsed.ID, jsonRPCCodeInvalidParams, "arguments must be an object")
		return
	}
	if s.authzGateEnabled || s.config.ScopeAuthorization != nil {
		checkErr := s.core.CheckToolCall(ctx, identity, parsed.ResourceID, parsed.Arguments)
		if s.writeScopeChallenge(ctx, w, parsed.ID, checkErr, true, scopeClientInfo(parsed.ClientInfo)) {
			return
		}
		if gateDenied(ctx, parsed.Method, checkErr) {
			writeModernDenied(w, parsed.ID, vmcp.DenyMessageToolCall)
			return
		}
	}
	// The refusal recorder classifies a backend tool that demanded mid-call
	// elicitation/sampling with no downstream session to forward it to — see
	// modern_capability_refusal.go and writeModernCallFailure.
	ctx, refusal := withCapabilityRefusalRecorder(ctx)
	result, err := s.core.CallTool(ctx, identity, parsed.ResourceID, parsed.Arguments, parsed.Meta)
	if err != nil {
		markAuthorizationDenial(ctx, err)
		// An unadvertised tool name is caller input, not a server fault, so it must
		// not launder into writeModernCallFailure's generic -32603. core.CallTool
		// holds tools/call to the advertised view (core_calls.go), so this is the
		// answer for a name hidden from tools/list by excludeAllTools/excludeAll/
		// filter -- matching what the Legacy path already returns for a tool it
		// never registered on the session (-32602, via toolhive-core mcpcompat's
		// translateUnknownToolError, which rewrites go-sdk's "unknown tool" message
		// to `tool "X" not found`), which writeModernError maps to HTTP 400. Same
		// code either way; the two eras differ only in message text.
		//
		// Deliberately NOT folded into writeModernDispatchError: that helper is
		// shared with resources/read, prompts/get and completion/complete, whose
		// not-found classification is a separate decision. The message names no
		// tool: an authorization denial is classified ahead of this (in
		// core.CallTool, which authorizes before checking the advertised view).
		// Omitting the name is a conservative choice rather than a mitigation --
		// a denial already answers 403 + JSONRPCCodeDenied against this 400 +
		// -32602, so the two are distinguishable either way.
		//
		// ErrAuthorizationFailed is excluded explicitly so this cannot depend on
		// branch order: authorizeToolCall wraps with a double %w (core_checks.go:84),
		// so errors.Is matches through both, and an Admission implementation whose
		// error happened to carry ErrNotFound would otherwise answer 400 instead of
		// 403. Not reachable today (pkg/authz does not import pkg/vmcp), but
		// ErrNotFound is exported and Admission is a public interface.
		if errors.Is(err, vmcp.ErrNotFound) && !errors.Is(err, vmcp.ErrAuthorizationFailed) {
			writeModernError(w, parsed.ID, jsonRPCCodeInvalidParams, "unknown tool")
			return
		}
		if s.writeScopeChallenge(ctx, w, parsed.ID, err, true, scopeClientInfo(parsed.ClientInfo)) {
			return
		}
		writeModernToolCallFailure(w, parsed, refusal, s.config.Name, s.config.Version, err)
		return
	}
	// Label the audit backend on the success path only. The stateless dispatcher
	// cannot pre-resolve the backend (routing is core-internal), so unlike the
	// Legacy handlers -- which set the label before the call and thus keep it on
	// backend-call failures -- a Modern backend-call failure audits without
	// backend_name. Accepted: the event still records the tool and the outcome.
	// (Same applies to resources/read and prompts/get below.)
	if result.BackendID != "" {
		if bi, ok := audit.BackendInfoFromContext(ctx); ok && bi != nil {
			bi.BackendName = s.backendDisplayName(ctx, result.BackendID)
		}
	}
	writeModernResult(w, parsed.ID, newModernCallToolResult(result, s.config.Name, s.config.Version))
}

// checkModernParamHeaders validates a Modern tools/call's Mcp-Param-* headers
// against its arguments (SEP-2243), using the x-mcp-header annotations of the
// tool as advertised to identity. A mismatch, a header missing for a present
// argument, or a header sent for an absent or null one returns a
// *mcpparser.RequestHeaderMismatchError (-32020, HTTP 400).
//
// vMCP drops the client's Mcp-Param-* headers on egress and derives new ones
// from the body (core.paramHeadersFor), so a backend always receives a
// consistent request and cannot detect a mismatch itself. A component in front
// of vMCP that routes or authorizes on these headers would otherwise act on a
// different value than vMCP's authorization and the backend do.
//
// The tool list is the same identity-filtered view tools/list returns, so a
// rejection reveals nothing about a tool the caller cannot see. A tool missing
// from it, or a list that fails, is left to core.CallTool, which answers
// either with its own error.
func (s *Server) checkModernParamHeaders(
	ctx context.Context, header http.Header, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) error {
	tools, err := s.core.ListTools(ctx, identity)
	if err != nil {
		return nil
	}
	idx := slices.IndexFunc(tools, func(t vmcp.Tool) bool { return t.Name == parsed.ResourceID })
	if idx < 0 {
		return nil
	}
	return mcpparser.CheckParamHeaders(tools[idx].InputSchema, parsed.Arguments, header)
}

// dispatchModernResourceRead re-homes authzCallGate's resources/read branch
// plus the post-dispatch TOCTOU reclassification (see writeModernDispatchError).
func (s *Server) dispatchModernResourceRead(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	if s.authzGateEnabled && gateDenied(ctx, parsed.Method,
		s.core.CheckResourceRead(ctx, identity, parsed.ResourceID)) {
		writeModernDenied(w, parsed.ID, vmcp.DenyMessageResourceRead)
		return
	}
	ctx, refusal := withCapabilityRefusalRecorder(ctx)
	result, err := s.core.ReadResource(ctx, identity, parsed.ResourceID)
	if err != nil {
		markAuthorizationDenial(ctx, err)
		writeModernCallFailure(w, parsed, refusal, vmcp.DenyMessageResourceRead, err)
		return
	}
	if result.BackendID != "" {
		if bi, ok := audit.BackendInfoFromContext(ctx); ok && bi != nil {
			bi.BackendName = s.backendDisplayName(ctx, result.BackendID)
		}
	}
	writeModernResult(w, parsed.ID, newModernReadResourceResult(result, s.config.Name, s.config.Version))
}

// dispatchModernPromptGet re-homes authzCallGate's prompts/get branch plus the
// post-dispatch TOCTOU reclassification (see writeModernDispatchError).
func (s *Server) dispatchModernPromptGet(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	// hasNonObjectArguments only checks object-ness, not per-value typing: the
	// SDK's GetPromptParams.Arguments is map[string]string, so it also rejects
	// a non-string argument VALUE (e.g. {"x":123}) at decode. Modern accepts
	// that shape -- narrower parity (object-shape only), not a behavior gap
	// worth closing here.
	if hasNonObjectArguments(parsed.Params) {
		writeModernError(w, parsed.ID, jsonRPCCodeInvalidParams, "arguments must be an object")
		return
	}
	if s.authzGateEnabled && gateDenied(ctx, parsed.Method,
		s.core.CheckPromptGet(ctx, identity, parsed.ResourceID)) {
		writeModernDenied(w, parsed.ID, vmcp.DenyMessagePromptGet)
		return
	}
	ctx, refusal := withCapabilityRefusalRecorder(ctx)
	result, err := s.core.GetPrompt(ctx, identity, parsed.ResourceID, parsed.Arguments)
	if err != nil {
		markAuthorizationDenial(ctx, err)
		writeModernCallFailure(w, parsed, refusal, vmcp.DenyMessagePromptGet, err)
		return
	}
	if result.BackendID != "" {
		if bi, ok := audit.BackendInfoFromContext(ctx); ok && bi != nil {
			bi.BackendName = s.backendDisplayName(ctx, result.BackendID)
		}
	}
	writeModernResult(w, parsed.ID, newModernGetPromptResult(result, s.config.Name, s.config.Version))
}

// modernCompleteWireParams is the completion/complete request params, decoded
// directly from parsed.Params. It mirrors go-sdk's CompleteParams,
// CompleteReference, CompleteParamsArgument, and CompleteContext field-for-field
// rather than reusing an SDK type. toolhive-core mcpcompat/mcp
// CompleteParams has an untyped Ref field (any), so there is no strongly-typed
// Modern reference shape to decode into directly. It stays local rather than
// adding JSON tags to vmcp.CompletionRef -- the domain type intentionally carries
// no wire coupling (anti-pattern #5, no mcp-go types crossing the core boundary).
type modernCompleteWireParams struct {
	Ref *struct {
		Type string `json:"type"`
		Name string `json:"name,omitempty"`
		URI  string `json:"uri,omitempty"`
	} `json:"ref"`
	Argument struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"argument"`
	Context *struct {
		Arguments map[string]string `json:"arguments,omitempty"`
	} `json:"context,omitempty"`
}

// dispatchModernComplete serves completion/complete. Unlike tools/call,
// resources/read, and prompts/get, there is no pre-dispatch Check* gate here
// -- call_gate.go documents this as a conscious choice: core.Complete
// authorizes the underlying prompt/resource ref at dispatch (the same
// get/read decision GetPrompt/ReadResource enforce), so gating on the wire
// would just duplicate that check ahead of an admission decision that isn't
// argument-conditional the way the gate's fast path assumes. An admission
// denial from core.Complete still reclassifies to 403 via
// writeModernDispatchError, exactly like the three gated verbs.
//
// This handler does not label the audit BackendInfo the way the three gated
// verbs above do: the Legacy coreCompletionHandler never set backend_name
// either, so completion is a pre-existing gap on both paths, not something
// introduced here.
func (s *Server) dispatchModernComplete(
	ctx context.Context, w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, identity *auth.Identity,
) {
	var params modernCompleteWireParams
	if err := json.Unmarshal(parsed.Params, &params); err != nil || params.Ref == nil || params.Ref.Type == "" {
		writeModernError(w, parsed.ID, jsonRPCCodeInvalidParams, "invalid completion/complete params: missing ref")
		return
	}
	if params.Argument.Name == "" {
		writeModernError(w, parsed.ID, jsonRPCCodeInvalidParams, "invalid completion/complete params: missing argument.name")
		return
	}
	ref := vmcp.CompletionRef{Type: params.Ref.Type, Name: params.Ref.Name, URI: params.Ref.URI}

	var contextArgs map[string]string
	if params.Context != nil {
		contextArgs = params.Context.Arguments
	}

	result, err := s.core.Complete(ctx, identity, ref, params.Argument.Name, params.Argument.Value, contextArgs)
	if err != nil {
		markAuthorizationDenial(ctx, err)
		writeModernDispatchError(w, parsed.ID, completionDenyMessage(ref.Type), err)
		return
	}
	writeModernResult(w, parsed.ID, newModernComplete(result, s.config.Name, s.config.Version))
}

// hasNonObjectArguments reports whether parsed.Params carries an "arguments"
// field that is present but NOT a JSON object (e.g. a string or array).
//
// The parser (handleNamedResourceMethod, parser.go:307) type-asserts
// paramsMap["arguments"].(map[string]interface{}) and silently drops the
// value to nil on a mismatch -- indistinguishable from "arguments absent" by
// the time ParsedMCPRequest.Arguments is built. The SDK path also rejects
// this shape before authz/the core is ever reached (coreToolHandler
// shape-checks req.Params.Arguments in serve_handlers.go; prompts/get gets
// the same pre-dispatch rejection for free because mcpcompat's
// GetPromptParams.Arguments is a concrete map[string]string, so a non-object
// value fails JSON decode before the handler runs) -- this function matches
// that TIMING, not the SDK's wire shape: the SDK's tools/call rejection
// surfaces as a 200 IsError tool result (conversion path), whereas this is a
// genuine JSON-RPC -32602, consistent with Modern's other protocol-level
// rejections (-32600/-32601). Modern must reject the same shape here, on the
// raw params, before that type information is lost -- otherwise a non-object
// arguments value silently authorizes and dispatches as a no-args call,
// diverging from the SDK path and potentially changing an
// argument-conditional authz decision. An absent or explicit-null "arguments"
// is a legitimate no-args call and is not rejected.
func hasNonObjectArguments(params json.RawMessage) bool {
	var raw struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &raw); err != nil || raw.Arguments == nil {
		return false
	}
	var obj map[string]any
	return json.Unmarshal(raw.Arguments, &obj) != nil
}

// gateDenied runs the PRE-dispatch admission classification for a gated
// method's Check* result, mirroring authzCallGate exactly: only an
// errors.Is(checkErr, vmcp.ErrAuthorizationFailed) denial returns true. Any
// other error falls through to the WARN+admit branch below, but only
// CheckToolCall can actually produce one: it re-aggregates
// (c.aggregatedView) and returns that error unwrapped on failure, so a
// tools/call gate can fail OPEN on an aggregation/backend-plumbing outage.
// CheckResourceRead and CheckPromptGet need no aggregated view and always
// wrap their error as vmcp.ErrAuthorizationFailed (core_checks.go), so their
// gates never take this fail-open path in practice. This WARN is the only
// operational signal of that fail-open outage admitting traffic; do not
// remove it.
func gateDenied(ctx context.Context, method string, checkErr error) bool {
	if checkErr == nil {
		return false
	}
	if errors.Is(checkErr, vmcp.ErrAuthorizationFailed) {
		// The caller answers 403; mark it as the policy refusal it is, as the
		// Legacy call gate does.
		markAuthorizationDenial(ctx, checkErr)
		return true
	}
	slog.WarnContext(ctx, "vmcp authz gate: non-authorization error, admitting request",
		"method", method, "error", checkErr)
	return false
}

// markAuthorizationDenial marks the request's audit denial marker with
// mcpparser.DenialReasonPolicyDenied when err is an authorization denial,
// which writeModernDispatchError and writeModernDenied answer with 403, so the
// audit middleware records the refusal as made here rather than by a backend.
// It does nothing for any other error, nor for an insufficient-scope refusal,
// which writeScopeChallenge marks itself, without a reason, wherever it is
// found.
func markAuthorizationDenial(ctx context.Context, err error) {
	var scope *vmcp.InsufficientScopeError
	if errors.Is(err, vmcp.ErrAuthorizationFailed) && !errors.As(err, &scope) {
		mcpparser.MarkDenied(ctx, mcpparser.DenialReasonPolicyDenied)
	}
}

// writeModernListError logs a List*/Discover failure server-side with the
// full error and writes a generic -32603 message to the client. Unlike
// writeModernDispatchError's call/read/get verbs, these errors surface
// aggregation and routing plumbing (backend IDs, upstream addressing), and
// security.md forbids exposing that detail to callers.
func writeModernListError(ctx context.Context, w http.ResponseWriter, id any, method string, err error) {
	slog.ErrorContext(ctx, "vmcp modern dispatch: list/discover failed", "method", method, "error", err)
	writeModernError(w, id, jsonRPCCodeInternalError, "internal error")
}

// writeModernPageError classifies a paginateModern failure. An invalid cursor is
// bad caller input, so it gets -32602 -- matching the spec's "handle invalid
// cursors gracefully" and go-sdk, which returns ErrInvalidParams for a cursor it
// cannot decode. The message deliberately does not say WHY the cursor was
// rejected: clients must treat cursors as opaque, so describing the internal
// encoding would invite them to construct one. Anything else here is an encode
// failure, i.e. a server-side fault, and falls through to -32603.
func writeModernPageError(ctx context.Context, w http.ResponseWriter, id any, method string, err error) {
	if errors.Is(err, errInvalidModernCursor) {
		writeModernError(w, id, jsonRPCCodeInvalidParams, "invalid cursor")
		return
	}
	writeModernListError(ctx, w, id, method, err)
}

// writeModernCallFailure classifies a POST-dispatch error from the three call
// verbs (tools/call, resources/read, prompts/get), layering the mid-call
// capability-refusal case on top of writeModernDispatchError's authz/generic
// classification. tools/call reaches it through writeModernToolCallFailure,
// which handles the URL elicitation answer first. On resources/read and
// prompts/get that answer falls through to writeModernDispatchError's generic
// -32603, whose message (the answer's Error()) never contains the URL.
//
//   - Authorization denials keep absolute priority (403 + denyMsg, so the
//     audit middleware still logs "denied") — a refusal can never mask one.
//   - A recorded refusal with the capability NOT declared in the request's
//     _meta clientCapabilities is the 2026-07-28 schema's
//     MissingRequiredClientCapabilityError: code -32021 with
//     data.requiredCapabilities naming what the server needed (an actionable
//     code a client can surface, where -32603 is opaque), served at the
//     spec-required HTTP 400; see writeModernMissingCapability.
//   - A recorded refusal with the capability DECLARED is deliberately NOT
//     -32021: the client did declare it, so blaming the client would be
//     wrong, and declaring the capability on a retry cannot help. The spec's
//     answer for a declared capability is resultType "input_required"
//     (multi-round retrieval, SEP-2322), which this dispatcher cannot produce
//     for a backend's mid-call request: the request arrives over a Legacy
//     backend session and has nothing to relay it through (vMCP renders
//     input_required only for the in-process URL elicitation answer, in
//     writeModernToolCallFailure) — and the 2026-07-28 error vocabulary has
//     no "operation not supported" code, so there is no conformant code for
//     this case at all (see the "unavailable to Modern clients" limitation in
//     docs/arch/10-virtual-mcp-architecture.md). It stays -32603, with a
//     vMCP-owned message that names the real cause instead of the backend's
//     laundered error string.
//
// Do not fold this into writeModernDispatchError: completion/complete also
// uses that helper but never installs a refusal recorder (SEP-2322 does not
// extend to completion/complete, so an input_required-shaped failure there
// has no spec-defined classification).
func writeModernCallFailure(
	w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, refusal *capabilityRefusalRecorder,
	denyMsg string, err error,
) {
	if capName := refusal.refused(); capName != "" && !errors.Is(err, vmcp.ErrAuthorizationFailed) {
		if !modernClientDeclaredCapability(parsed.Meta, capName) {
			writeModernMissingCapability(w, parsed.ID, capName)
			return
		}
		writeModernError(w, parsed.ID, jsonRPCCodeInternalError, fmt.Sprintf(
			"backend requires the %q client capability mid-call; serving it on protocol %s requires "+
				"multi-round retrieval (SEP-2322), which this server does not implement",
			capName, mcpparser.MCPVersionModern))
		return
	}
	writeModernDispatchError(w, parsed.ID, denyMsg, err)
}

// writeModernToolCallFailure classifies a tools/call failure, in the same
// order as legacyToolCallError: an authorization denial (403, through
// writeModernCallFailure), then the URL elicitation answer
// (vmcp.URLElicitationRequiredError, below), then a delegated authorization
// requirement (a complete isError tool result naming only the provider), then
// an unavailable delegated credential (-32603 with a fixed message, through
// writeModernDispatchError). Every other error goes to writeModernCallFailure.
//
// The URL elicitation answer renders as follows, checked in this order:
//
//   - When the request is a retry whose inputResponses decline or cancel an
//     elicitation, it renders as an isError tool result carrying the
//     messages, without the URL, whatever capabilities the retry declares
//     and whatever elicitation IDs the decorator returned this time
//     (modernURLElicitationRefused). The spec requires servers to handle
//     decline and cancel; asking again would loop the user through the same
//     prompt until the client's retry cap. vMCP does not pass inputResponses
//     to the decorator, so the decorator answers the retry the same way, and
//     this is where the user's refusal is honored. It comes first so that a
//     retry which stops declaring elicitation.url cannot receive the
//     embedder's fallback text, which may carry the link the user refused.
//   - When the client did not declare clientCapabilities.elicitation.url
//     (including a request that sends no client capabilities), it renders as
//     -32021 naming elicitation.url, with the elicitation messages and
//     without the URL (writeModernURLElicitationUnsupported): the spec
//     forbids sending a mode the client did not declare, and the URL must not
//     reach a client that would hand it to a model instead of a user. When
//     the embedder set vmcp.URLElicitationRequiredError.WithFallback, it
//     renders instead as an isError tool result carrying that text: the
//     embedder chose to finish the call with a tool error rather than ask for
//     URL mode, so processing no longer requires the capability that -32021
//     reports.
//   - Otherwise it renders as resultType "input_required" carrying one
//     elicitation/create request with mode "url" per elicitation
//     (writeModernInputRequired). An accept response with the same answer
//     re-issued asks again: the user finished the page but the decorator
//     still needs the credential, and the client's retry cap bounds that.
func writeModernToolCallFailure(
	w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, refusal *capabilityRefusalRecorder,
	serverName, serverVersion string, err error,
) {
	if errors.Is(err, vmcp.ErrAuthorizationFailed) {
		writeModernCallFailure(w, parsed, refusal, vmcp.DenyMessageToolCall, err)
		return
	}
	if answer, ok := vmcp.URLElicitationFromError(err); ok {
		writeModernURLElicitationAnswer(w, parsed, serverName, serverVersion, answer)
		return
	}
	var authReq *authtypes.DelegatedAuthRequiredError
	if errors.As(err, &authReq) && authReq != nil {
		writeModernIsErrorText(w, parsed.ID, serverName, serverVersion, authReq.Error())
		return
	}
	// Explicit, so a recorded capability refusal cannot mask the credential failure.
	if authtypes.DelegatedCredentialError(err) == authtypes.ErrDelegatedCredentialUnavailable {
		writeModernDispatchError(w, parsed.ID, vmcp.DenyMessageToolCall, err)
		return
	}
	writeModernCallFailure(w, parsed, refusal, vmcp.DenyMessageToolCall, err)
}

// writeModernURLElicitationAnswer renders a URL elicitation answer from a
// tools/call failure as described on writeModernToolCallFailure.
func writeModernURLElicitationAnswer(
	w http.ResponseWriter, parsed *mcpparser.ParsedMCPRequest, serverName, serverVersion string,
	answer *vmcp.URLElicitationRequiredError,
) {
	if modernURLElicitationRefused(parsed.Params) {
		writeModernIsErrorText(w, parsed.ID, serverName, serverVersion, answer.Message())
		return
	}
	if !modernClientDeclaredURLElicitation(parsed.Meta) {
		if text, ok := answer.MissingCapabilityFallback(); ok {
			writeModernIsErrorText(w, parsed.ID, serverName, serverVersion, text)
			return
		}
		writeModernURLElicitationUnsupported(w, parsed.ID, answer)
		return
	}
	writeModernInputRequired(w, parsed.ID, inputRequiredFromURLElicitation(answer), serverName, serverVersion)
}

// writeModernIsErrorText writes a complete isError tool result whose only
// content is text, at HTTP 200.
func writeModernIsErrorText(w http.ResponseWriter, id any, serverName, serverVersion, text string) {
	writeModernResult(w, id, newModernCallToolResult(&vmcp.ToolCallResult{
		Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: text}},
		IsError: true,
	}, serverName, serverVersion))
}

// writeModernMissingCapability writes the MissingRequiredClientCapabilityError
// (-32021, data.requiredCapabilities typed as a ClientCapabilities object) for
// a backend's mid-call refusal, through writeModernMissingCapabilityError.
//
// It serves only a backend's mid-call refusal. The message names both the
// capability AND the gateway limitation, so a caller that reacts to -32021 by
// declaring the capability on a retry learns immediately that doing so will
// not help here: a backend's mid-call request cannot be relayed as
// input_required (the declared case is served by writeModernCallFailure's
// -32603 branch). The URL elicitation answer, where declaring the capability
// does help, has its own writer, writeModernURLElicitationUnsupported.
//
// id follows writeModernError (modern_envelope.go): absent (via
// transportsession.HasJSONRPCID) is encoded by omitting the "id" key, never
// as null.
func writeModernMissingCapability(w http.ResponseWriter, id any, capName string) {
	writeModernMissingCapabilityError(w, id, fmt.Sprintf(
		"this tool requires the %q client capability mid-call, which the request did not declare; "+
			"note that declaring it will not help on protocol %s — serving mid-call capability "+
			"requests needs multi-round retrieval (SEP-2322), which this server does not implement",
		capName, mcpparser.MCPVersionModern),
		map[string]any{capName: map[string]any{}})
}

// writeModernURLElicitationUnsupported writes the fallback for a URL
// elicitation answer when the Modern client did not declare
// clientCapabilities.elicitation.url: -32021 with data.requiredCapabilities
// {elicitation: {url: {}}}, through writeModernMissingCapabilityError.
//
// Unlike writeModernMissingCapability, the message tells the client that
// declaring elicitation.url and retrying will work, because here it does. It
// leads with the embedder's elicitation messages (answer.Message), which every
// other fallback shows too. Neither the message nor the data carries the URL:
// a client that did not declare URL mode may hand the error to a model, which
// could follow the link and skip the user consent step URL mode exists for.
func writeModernURLElicitationUnsupported(w http.ResponseWriter, id any, answer *vmcp.URLElicitationRequiredError) {
	writeModernMissingCapabilityError(w, id,
		answer.Message()+" (this tool call needs the user to visit a URL, which requires URL-mode elicitation; "+
			`declare the "elicitation.url" client capability and retry the call)`,
		map[string]any{capabilityElicitation: map[string]any{elicitationModeURL: map[string]any{}}})
}

// writeModernMissingCapabilityError writes a MissingRequiredClientCapabilityError
// (-32021) at HTTP 400, as SEP-2575 requires, with message and
// data.requiredCapabilities (a ClientCapabilities object). Both -32021 writers
// go through it, so the status is chosen in one place.
//
// The 400 is safe for a current go-sdk client: it decodes the JSON-RPC
// body of a non-2xx response and wraps it in jsonrpc2.ErrRejected, so the call
// fails and the session survives (go-sdk#1117, fixed upstream). Earlier
// go-sdk clients treat a non-transient 4xx as a connection failure and close
// the session. vMCP's own Modern backend client reads the body of a 400
// (readModernEnvelope in pkg/vmcp/client).
//
// It is written directly rather than through mcpparser.WriteClassificationError
// because that helper takes its message from a CodedError's Error(), and
// these messages are built per call.
//
// id follows writeModernError (modern_envelope.go): absent (via
// transportsession.HasJSONRPCID) is encoded by omitting the "id" key, never
// as null.
func writeModernMissingCapabilityError(
	w http.ResponseWriter, id any, message string, requiredCapabilities map[string]any,
) {
	envelope := map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    mcpparser.CodeMissingClientCapability,
			"message": message,
			"data":    map[string]any{"requiredCapabilities": requiredCapabilities},
		},
	}
	if transportsession.HasJSONRPCID(id) {
		envelope["id"] = id
	}
	writeModernEnvelope(w, http.StatusBadRequest, envelope)
}

// writeModernDispatchError classifies a POST-dispatch error from
// CallTool/ReadResource/GetPrompt. Check* and the real call each re-aggregate
// independently (documented "aggregates twice" on CheckToolCall), so a
// concurrent backend health flip, cache refresh, or annotation change
// (TOCTOU) can have Check* allow and the call itself deny. That denial MUST
// still surface as 403 + denyMsg -- the same as the pre-dispatch gate -- so
// the audit middleware logs it as "denied" rather than "failure"; it is
// therefore tested FIRST, before falling through to the generic internal
// error.
//
// A domain error that carries its own stable JSON-RPC code and data
// (mcpparser.CodedError — e.g. the rate limiter's 429 with
// data.retryAfterSeconds) is written with that code rather than laundered
// into -32603. This is the Modern counterpart of the SDK path's
// conversion.ErrorToToolResult, whose CodedError branch preserves the same
// code/data in an IsError tool result's structuredContent because the SDK
// tool-handler seam cannot emit a custom JSON-RPC error object. This
// dispatcher owns the envelope, so it emits the real thing (mirroring how
// #6061 classified mid-call capability refusals as -32021 instead of
// -32603). Authorization denials are still tested first: a coded error can
// never mask a denial's 403.
//
// An unavailable delegated credential that no delegated authorization
// requirement outranks renders as -32603 with the fixed message
// "upstream credential unavailable", never err.Error(), so no context wrapped
// around it reaches the client. For other uncoded errors, reuse err.Error() to
// match the generic behavior on the SDK path.
func writeModernDispatchError(w http.ResponseWriter, id any, denyMsg string, err error) {
	// Denial first (matches conversion.ErrorToToolResult): an error that is
	// both a CodedError and wraps ErrAuthorizationFailed must render as the
	// denial, never as retry-shaped coded data (the sets are disjoint today;
	// this ordering is the invariant).
	if errors.Is(err, vmcp.ErrAuthorizationFailed) {
		writeModernDenied(w, id, denyMsg)
		return
	}
	if authtypes.DelegatedCredentialError(err) == authtypes.ErrDelegatedCredentialUnavailable {
		writeModernError(w, id, jsonRPCCodeInternalError, authtypes.ErrDelegatedCredentialUnavailable.Error())
		return
	}
	var coded mcpparser.CodedError
	if errors.As(err, &coded) {
		writeModernCodedError(w, id, err, coded)
		return
	}
	writeModernError(w, id, jsonRPCCodeInternalError, err.Error())
}
