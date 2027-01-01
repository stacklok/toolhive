// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	"github.com/stacklok/toolhive/pkg/vmcp/router"
)

// CallTool invokes the named tool. Composite tools (those defined as workflows)
// execute through a per-call composer bound to the freshly aggregated routing
// table; all other names route to a single backend via a session router built
// from the same table. Returns vmcp.ErrNotFound for an unadvertised name and
// vmcp.ErrAuthorizationFailed when admission denies identity the call, or when
// identity's access token is bound to one call (pkg/vmcp/callbinding) and the
// name dispatches to a composite tool or to a backend other than the one the
// token names.
//
// A composite tool is authorized and run on prepared arguments: a JSON string
// sent for a non-string parameter is decoded when it holds a value of the
// declared type ("3" for an integer), and the declared parameter defaults are
// filled in for the arguments the caller omits or sends as null. Admission
// sees every number as a float64, as a client sends it. An argument whose
// JSON type is still not the declared one is refused with vmcp.ErrInvalidInput
// after admission allows the call.
//
// With sign-in tools enabled (aggregator.WithSignInTools), a backend whose
// upstream provider identity has not connected is answered without calling it:
// its sign-in tool returns the backend's *authtypes.DelegatedAuthRequiredError,
// and the sign-in name of a backend that is no longer pending, called without
// a call-bound token, gets a text result (see unadvertisedCall).
//
// When a ConnectAnswerer is configured, a *authtypes.DelegatedAuthRequiredError
// from the sign-in tool or from a real tool's backend call is passed to it, and
// a non-nil answer (a *vmcp.URLElicitationRequiredError) is returned in its
// place. A nil answer or an answerer error keeps the original error.
// ErrDelegatedCredentialUnavailable, an error that already carries a denial
// (vmcp.ErrAuthorizationFailed) or a URL elicitation, composite tool steps,
// resources/read and prompts/get are never converted.
//
// "Unadvertised" here means the AGGREGATION view that ListTools filters — NOT
// the routing table, which intentionally holds more (see the advertised-view
// check below). Admission narrowing on top of that view is enforced separately,
// by authorizeToolCall. So a tool hidden by excludeAllTools, per-workload
// excludeAll, or filter is not directly callable, while composite workflow steps
// may still reach it.
//
// args and meta are treated as read-only and copied before being forwarded
// (go-style: copy before mutating caller input). The call admission check (tool:call)
// runs here, even for a tool that ListTools shows through the read check. A listed tool
// can therefore still be refused. identity is never logged. See ListTools for the
// nil/anonymous semantics.
func (c *coreVMCP) CallTool(
	ctx context.Context,
	identity *auth.Identity,
	name string,
	args map[string]any,
	meta map[string]any,
) (*vmcp.ToolCallResult, error) {
	ctx = withExplicitIdentity(ctx, identity)

	argsCopy := maps.Clone(args)
	metaCopy := maps.Clone(meta)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}

	// Resolve the advertised view ONCE and thread it through the three consumers
	// below (admission, the not-found guard, the composite branch). Each of
	// accessibleComposites and advertisedTools re-runs FilterWorkflowDefsForSession,
	// FilterWorkflowDefsByAnnotations and ConvertWorkflowDefsToTools, so computing them per
	// consumer meant three passes and two concatenated-slice allocations per call.
	// Sharing one result also removes any chance of the admission lookup and the
	// guard below disagreeing about what is advertised.
	composites := c.accessibleComposites(agg)
	advertised := c.advertisedToolsWith(agg, composites)
	tool := findAdvertisedTool(advertised, name)

	// A composite tool is authorized, and then runs, with JSON-string arguments
	// decoded and its declared parameter defaults filled in, so a policy over an
	// argument sees the value the workflow uses even when the caller omits it or
	// sends it as a string.
	argsCopy, authzArgs := compositeCallArgs(composites, name, argsCopy)

	if err := c.authorizeToolCall(ctx, identity, name, authzArgs,
		toolForAuthorization(identity, agg, tool, name)); err != nil {
		return nil, err
	}

	// Hold the call to the ADVERTISED view, not the routing table. The routing
	// table deliberately carries every backend tool — including those hidden from
	// tools/list by excludeAllTools, per-workload excludeAll, or filter — so that
	// composite-tool workflow STEPS can reach them (#3636,
	// aggregator/default_aggregator.go:349). Workflow steps never come through
	// here: a composite enters CallTool once under its own (advertised) name and
	// its steps then run composer -> router.RouteTool -> backendClient.CallTool,
	// bypassing this method. So narrowing to the advertised set closes direct
	// invocation of a hidden tool without weakening #3636 at all.
	//
	// This is checked AFTER authorizeToolCall on purpose: a tool that admission
	// denies must keep returning ErrAuthorizationFailed, never ErrNotFound, or the
	// two errors together would let a caller probe which denied tools exist.
	//
	// advertised includes accessible composites, so an advertised workflow still
	// resolves here and falls through to the composite branch below. Note this
	// also rejects RouteTool's "{workloadID}.{toolName}" alias
	// (router.ResolveToolRef) for a direct call: an alias is never an
	// advertised name. That alias exists for workflow step definitions and keeps
	// working there, inside the composer.
	if tool == nil {
		return c.answerUnadvertised(ctx, identity, agg, name, argsCopy)
	}

	// Composite tool: execute only when the workflow is actually advertised in the
	// current view. This uses the same gate as ListTools (accessibleComposites), so
	// advertised equals executed. A backend tool named like a configured composite
	// is never advertised (unshadowedTools), so that name runs the composite or,
	// while the composite is withheld, is answered as unavailable above.
	if def, ok := composites[name]; ok {
		return c.callComposite(ctx, identity, agg, name, def, args, argsCopy)
	}

	// Backend tool: route by the fresh table's entry for the advertised name. The
	// backend client translates the advertised name to the backend's capability
	// name internally (client.go:772), mirroring the legacy tool handler.
	// The sign-in tool is not in the routing table and never reaches its backend:
	// the call binding is checked against the tool's own backend, then answered.
	if tool.SignIn != nil {
		if err := checkCallBinding(ctx, identity, name, &vmcp.BackendTarget{WorkloadID: tool.BackendID}); err != nil {
			return nil, err
		}
		if err := requireNoSignInArgs(name, argsCopy); err != nil {
			return nil, err
		}
		result, err := answerSignIn(agg, tool.BackendID)
		if err != nil {
			return nil, c.connectAnswer(ctx, identity, tool.BackendID, name, err)
		}
		return result, nil
	}
	// An exact lookup, not RouteTool: name was authorized as the advertised
	// tool of tool.BackendID, and RouteTool reads a dotted name as a step
	// reference, so an advertised "stripe.charge" of backend notes would be
	// routed to backend stripe's "charge" past that authorization.
	var target *vmcp.BackendTarget
	if agg.RoutingTable != nil {
		target = agg.RoutingTable.Tools[name]
	}
	if target == nil {
		return nil, fmt.Errorf("%w: tool %q", vmcp.ErrNotFound, name)
	}
	if err := checkCallBinding(ctx, identity, name, target); err != nil {
		return nil, err
	}
	// SEP-2243 Mcp-Param-* mirroring: a backend MAY designate tool parameters,
	// via x-mcp-header in its inputSchema, whose values it also expects as HTTP
	// headers — and rejects the call with -32020 if they are missing. Deriving
	// that here is what makes an annotating backend callable at all. The core is
	// the right place because the aggregated view already holds the tool's
	// schema, so the backend client needs no schema cache of its own.
	paramHeaders, err := paramHeadersFor(agg.Tools, name, argsCopy)
	if err != nil {
		return nil, err
	}

	result, err := c.backendClient.CallTool(ctx, target, name, argsCopy, metaCopy, paramHeaders)
	if err != nil {
		return nil, c.connectAnswer(ctx, identity, target.WorkloadID, name, err)
	}
	result.BackendID = target.WorkloadID
	if agg.RoutingTable != nil && agg.RoutingTable.NamespaceResourceURIs {
		namespaceContentURIs(result.Content, target.WorkloadID)
	}
	return result, nil
}

// connectAnswer returns the URL elicitation answer for err when err carries a
// *authtypes.DelegatedAuthRequiredError and an answerer is configured and
// returns one. In every other case, including an answerer that returns nil or
// fails, it returns err. An err that already carries a denial
// (vmcp.ErrAuthorizationFailed) or a URL elicitation is returned as it is
// without calling the answerer, because the renderers rank both above the
// delegated authorization-required error. The identity is never logged.
func (c *coreVMCP) connectAnswer(
	ctx context.Context, identity *auth.Identity, backendID, name string, err error,
) error {
	var authReq *authtypes.DelegatedAuthRequiredError
	if c.connectAnswerer == nil || !errors.As(err, &authReq) || authReq == nil {
		return err
	}
	if errors.Is(err, vmcp.ErrAuthorizationFailed) {
		slog.DebugContext(ctx, "connect answerer skipped; the error is a denial",
			"provider", authReq.Provider, "backend", backendID, "reason", "denied")
		return err
	}
	if _, ok := vmcp.URLElicitationFromError(err); ok {
		slog.DebugContext(ctx, "connect answerer skipped; the error already carries an answer",
			"provider", authReq.Provider, "backend", backendID, "reason", "already_answered")
		return err
	}
	answer, answerErr := c.connectAnswerer(ctx, vmcp.ConnectRequest{
		Identity:  identity,
		Provider:  authReq.Provider,
		BackendID: backendID,
		ToolName:  name,
	})
	switch {
	case answerErr != nil:
		slog.DebugContext(ctx, "connect answerer failed; keeping the authorization error",
			"provider", authReq.Provider, "backend", backendID, "reason", "answerer_error", "error", answerErr)
	case answer == nil:
		slog.DebugContext(ctx, "connect answerer gave no answer; keeping the authorization error",
			"provider", authReq.Provider, "backend", backendID, "reason", "no_answer")
	default:
		if _, ok := vmcp.URLElicitationFromError(answer); ok {
			return answer
		}
		slog.DebugContext(ctx, "connect answerer gave an unusable answer; keeping the authorization error",
			"provider", authReq.Provider, "backend", backendID, "reason", "invalid_answer")
	}
	return err
}

// checkCallBinding holds a call made with a call-bound access token (see
// pkg/vmcp/callbinding) to the backend its entry names, on the routing table
// this call dispatches with. target is nil for a composite tool, which a
// call-bound token may not run. The server's call-binding middleware checked
// the route before admitting the call, on an earlier aggregation; a backend
// that dropped out of the view in between could move the name to another
// backend. Like the admission decision above, the check is repeated here on the
// view the call is dispatched from, and fails closed with
// ErrAuthorizationFailed, as it does for a list-call entry or an unusable
// claim. A token without an entry passes.
func checkCallBinding(ctx context.Context, identity *auth.Identity, name string, target *vmcp.BackendTarget) error {
	if identity == nil {
		return nil
	}
	token, reason := callbinding.FromClaims(identity.Claims, nil)
	switch {
	case reason != "":
		return fmt.Errorf("%w: tool %q: call-bound token refused (%s)", vmcp.ErrAuthorizationFailed, name, reason)
	case token == nil:
		return nil
	case token.Entry.IsList():
		return fmt.Errorf("%w: tool %q: a list-call token cannot call a tool", vmcp.ErrAuthorizationFailed, name)
	case target == nil:
		slog.WarnContext(ctx, "call binding: refused a call-bound call that dispatches to a composite tool",
			"tool", name, "server", token.Entry.Server)
		return fmt.Errorf("%w: tool %q: call-bound token cannot run a composite tool", vmcp.ErrAuthorizationFailed, name)
	case target.WorkloadID != token.Entry.Server:
		slog.WarnContext(ctx, "call binding: refused a call-bound call routed to another backend",
			"tool", name, "server", token.Entry.Server, "target", target.WorkloadID)
		return fmt.Errorf("%w: tool %q: call-bound token names another backend", vmcp.ErrAuthorizationFailed, name)
	}
	return nil
}

// ReadResource reads the resource at uri from its backend. Returns
// vmcp.ErrNotFound for an unadvertised URI and vmcp.ErrAuthorizationFailed when
// admission denies identity the read. See ListTools for identity semantics.
func (c *coreVMCP) ReadResource(
	ctx context.Context,
	identity *auth.Identity,
	uri string,
) (*vmcp.ResourceReadResult, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}

	if err := c.authorizeResourceRead(ctx, identity, uri); err != nil {
		return nil, err
	}

	target, err := router.NewSessionRouter(agg.RoutingTable).RouteResource(ctx, uri)
	if err != nil {
		if errors.Is(err, router.ErrResourceNotFound) {
			if len(uri) > vmcp.MaxResourceURILength {
				return nil, fmt.Errorf("%w: resource URI exceeds %d bytes", vmcp.ErrNotFound, vmcp.MaxResourceURILength)
			}
			return nil, fmt.Errorf("%w: resource %q", vmcp.ErrNotFound, uri)
		}
		return nil, fmt.Errorf("routing resource %q: %w", uri, err)
	}
	// Pass the advertised URI; the backend client owns the single translation to
	// the backend's capability name (client.go:874), matching CallTool.
	// A template route leaves OriginalCapabilityName empty, so a namespaced
	// expanded URI is unwrapped here before that translation.
	forwardURI := uri
	namespaced := agg.RoutingTable != nil && agg.RoutingTable.NamespaceResourceURIs
	if namespaced {
		forwardURI = vmcp.BackendResourceURI(target, uri, true)
	}
	result, err := c.backendClient.ReadResource(ctx, target, forwardURI)
	if err != nil {
		return nil, err
	}
	result.BackendID = target.WorkloadID
	if namespaced {
		namespaceReadContents(result, target.WorkloadID)
	}
	return result, nil
}

// GetPrompt retrieves the named prompt from its backend. args is treated as
// read-only and copied before being forwarded. Returns vmcp.ErrNotFound for an
// unadvertised name and vmcp.ErrAuthorizationFailed when admission denies identity
// the get. See ListTools for identity semantics.
func (c *coreVMCP) GetPrompt(
	ctx context.Context,
	identity *auth.Identity,
	name string,
	args map[string]any,
) (*vmcp.PromptGetResult, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}

	if err := c.authorizePromptGet(ctx, identity, name); err != nil {
		return nil, err
	}

	target, err := router.NewSessionRouter(agg.RoutingTable).RoutePrompt(ctx, name)
	if err != nil {
		if errors.Is(err, router.ErrPromptNotFound) {
			return nil, fmt.Errorf("%w: prompt %q", vmcp.ErrNotFound, name)
		}
		return nil, fmt.Errorf("routing prompt %q: %w", name, err)
	}
	// Pass the advertised name; the backend client owns the single translation to
	// the backend's capability name (client.go:927), matching CallTool.
	result, err := c.backendClient.GetPrompt(ctx, target, name, maps.Clone(args))
	if err != nil {
		return nil, err
	}
	result.BackendID = target.WorkloadID
	if agg.RoutingTable != nil && agg.RoutingTable.NamespaceResourceURIs {
		namespacePromptContents(result, target.WorkloadID)
	}
	return result, nil
}

// Complete resolves argument-completion candidates for the referenced prompt or
// resource template. It resolves the backend from the freshly aggregated routing
// table (prompts table for a prompt ref, resource-templates table with a concrete
// fallback for a resource ref), admission-checks the referenced capability (the same
// get/read decision GetPrompt/ReadResource enforce), and forwards to the backend.
//
// An unroutable ref returns an empty (non-nil) result rather than an error, matching
// the MCP spec's lenient completion semantics (a client asking for completions on an
// unknown ref should get no candidates, not a protocol error). Admission denial
// returns an error wrapping vmcp.ErrAuthorizationFailed. See ListTools for identity
// semantics; identity is never logged.
func (c *coreVMCP) Complete(
	ctx context.Context,
	identity *auth.Identity,
	ref vmcp.CompletionRef,
	argName, argValue string,
	contextArgs map[string]string,
) (*vmcp.CompletionResult, error) {
	ctx = withExplicitIdentity(ctx, identity)

	agg, err := c.aggregatedView(ctx)
	if err != nil {
		return nil, err
	}

	sessionRouter := router.NewSessionRouter(agg.RoutingTable)

	switch ref.Type {
	case vmcp.CompletionRefTypePrompt:
		if err := c.authorizePromptGet(ctx, identity, ref.Name); err != nil {
			return nil, err
		}
		target, err := sessionRouter.RoutePrompt(ctx, ref.Name)
		if err != nil {
			if errors.Is(err, router.ErrPromptNotFound) {
				return emptyCompletion(), nil
			}
			return nil, fmt.Errorf("routing prompt %q for completion: %w", ref.Name, err)
		}
		return c.backendClient.Complete(ctx, target, ref, argName, argValue, contextArgs)

	case vmcp.CompletionRefTypeResource:
		if err := c.authorizeResourceTemplateRead(ctx, identity, ref.URI); err != nil {
			return nil, err
		}
		// RouteResource matches the URI against concrete resources first, then the
		// resource-template table (the same fallback ReadResource uses).
		target, err := sessionRouter.RouteResource(ctx, ref.URI)
		if err != nil {
			if errors.Is(err, router.ErrResourceNotFound) {
				return emptyCompletion(), nil
			}
			return nil, fmt.Errorf("routing resource %q for completion: %w", ref.URI, err)
		}
		if agg.RoutingTable != nil && agg.RoutingTable.NamespaceResourceURIs {
			ref.URI = vmcp.BackendResourceURI(target, ref.URI, true)
		}
		return c.backendClient.Complete(ctx, target, ref, argName, argValue, contextArgs)

	default:
		// Unknown ref type: no candidates, not a hard error (lenient completion).
		slog.Debug("unknown completion ref type, returning empty completion", "ref_type", ref.Type)
		return emptyCompletion(), nil
	}
}

// emptyCompletion returns a non-nil, empty completion result. It is the lenient
// answer for an unroutable or unknown completion ref.
func emptyCompletion() *vmcp.CompletionResult {
	return &vmcp.CompletionResult{Values: []string{}}
}

// callComposite runs the admitted call to name, the composite tool def. args
// is the caller's map, and filled is its prepared copy (compositeCallArgs),
// which admission decided on and the workflow runs with.
//
// The parameter types are checked after admission, like CallTool's not-found
// guard, so a denied caller learns nothing from them. Only the arguments the
// caller sent are checked, as prepared; a default filled in for an omitted
// argument comes from the configuration and is not.
func (c *coreVMCP) callComposite(
	ctx context.Context,
	identity *auth.Identity,
	agg *aggregator.AggregatedCapabilities,
	name string,
	def *composer.WorkflowDefinition,
	args map[string]any,
	filled map[string]any,
) (*vmcp.ToolCallResult, error) {
	if err := checkCallBinding(ctx, identity, name, nil); err != nil {
		return nil, err
	}
	// A null the caller sent counts as omitted: it is not checked, even when
	// a default replaced it.
	sent := make(map[string]any, len(args))
	for k, v := range args {
		if v != nil {
			sent[k] = filled[k]
		}
	}
	if err := composer.CheckParameterTypes(def.Parameters, sent); err != nil {
		slog.WarnContext(ctx, "refused a composite tool call with a wrongly typed argument",
			"tool", name, "error", err)
		return nil, err
	}
	// A composite step's authorization error is not converted: a retry after
	// the connect would re-run the whole workflow, repeating steps that
	// already had side effects.
	engine := c.composerFactory(agg.RoutingTable, agg.Tools)
	return executeComposite(ctx, identity, engine, def, filled)
}

// compositeCallArgs prepares args for a call to the composite tool name. It
// decodes JSON strings sent for non-string parameters
// (composer.DecodeStringParameters), then fills in the declared defaults for
// omitted or null parameters (composer.ApplyParameterDefaults). Decoding
// comes first so that "null" sent for a nullable parameter gets its default
// too.
//
// It returns the prepared arguments the workflow runs with, and the same
// values with every number as a float64 (composer.NumbersAsFloat64) for
// CallTool and CheckToolCall to authorize. A default loaded from YAML is a Go
// int, which Cedar reads as a Long, while a number a client sends is a
// float64, which Cedar reads as a decimal; policies are written for the
// decimal. The workflow keeps the int, so a template renders 1000000, not
// 1e+06. For a name not in composites, both results are args itself. args is
// not modified.
func compositeCallArgs(
	composites map[string]*composer.WorkflowDefinition, name string, args map[string]any,
) (run, authz map[string]any) {
	def, ok := composites[name]
	if !ok {
		return args, args
	}
	run = composer.ApplyParameterDefaults(def.Parameters,
		composer.DecodeStringParameters(def.Parameters, args))
	return run, composer.NumbersAsFloat64(run)
}

// executeComposite runs a composite-tool workflow and converts the result to a
// ToolCallResult. Workflow failures are returned as an IsError result (not a
// transport error).
//
// The exception is a delegated credential failure that no authorization
// denial or URL elicitation answer outranks (vmcp.DelegatedCredentialFailure):
// it is returned as the bare delegated error, so the protocol renderers answer
// it exactly as they answer a direct call, without workflow or step context.
// A failure that also carries a denial or an answer is flattened as before.
//
// identity is the caller passed to CallTool; the workflow runs on a context
// carrying it, per the identity rule on the VMCP interface. CallTool already
// derives that context at entry; withExplicitIdentity here is idempotent and
// keeps executeComposite correct when called directly.
func executeComposite(
	ctx context.Context,
	identity *auth.Identity,
	engine composer.Composer,
	def *composer.WorkflowDefinition,
	params map[string]any,
) (*vmcp.ToolCallResult, error) {
	ctx = withExplicitIdentity(ctx, identity)
	result, err := engine.ExecuteWorkflow(ctx, def, params)
	if err != nil {
		if delegated := vmcp.DelegatedCredentialFailure(err); delegated != nil {
			slog.Debug("workflow failed on a delegated credential", "tool", def.Name, "error", err)
			return nil, delegated
		}
		if errors.Is(err, context.DeadlineExceeded) {
			slog.Warn("workflow execution timeout", "tool", def.Name, "error", err)
			return compositeErrorResult("Workflow execution timeout exceeded"), nil
		}
		slog.Error("workflow execution failed", "tool", def.Name, "error", err)
		return compositeErrorResult(fmt.Sprintf("Workflow execution failed: %v", err)), nil
	}
	if result == nil {
		slog.Error("workflow executor returned nil result", "tool", def.Name)
		return compositeErrorResult("Workflow executor returned nil result"), nil
	}
	if result.Error != nil {
		if delegated := vmcp.DelegatedCredentialFailure(result.Error); delegated != nil {
			slog.Debug("workflow failed on a delegated credential", "tool", def.Name, "error", result.Error)
			return nil, delegated
		}
		slog.Error("workflow completed with error", "tool", def.Name, "error", result.Error)
		return compositeErrorResult(fmt.Sprintf("Workflow error: %v", result.Error)), nil
	}

	jsonBytes, err := json.Marshal(result.Output)
	if err != nil {
		return compositeErrorResult(fmt.Sprintf("failed to marshal output: %v", err)), nil
	}
	return &vmcp.ToolCallResult{
		Content:           []vmcp.Content{{Type: vmcp.ContentTypeText, Text: string(jsonBytes)}},
		StructuredContent: result.Output,
	}, nil
}

// paramHeadersFor derives the SEP-2243 Mcp-Param-* headers for a call to the
// named tool, from the tool's own x-mcp-header annotations and the call's
// arguments. Returns nil when the tool is not in the view or declares no
// annotations — the common case, and cheap: ParamHeaders exits immediately on a
// schema with no annotation.
//
// A malformed annotation cannot reach here: pkg/vmcp/client rejects such a tool
// at ingestion, so it is never advertised. An UNMIRRORABLE ARGUMENT can, though —
// the caller supplies the values — and is surfaced as an invalid-parameters error
// rather than dropped, because silently omitting the header would make the
// backend answer -32020 and turn a caller mistake into an opaque backend failure.
func paramHeadersFor(tools []vmcp.Tool, name string, args map[string]any) (map[string]string, error) {
	idx := slices.IndexFunc(tools, func(t vmcp.Tool) bool { return t.Name == name })
	if idx < 0 {
		return nil, nil
	}
	headers, err := mcpparser.ParamHeadersForSchema(tools[idx].InputSchema, args)
	if err == nil {
		return headers, nil
	}
	if errors.Is(err, mcpparser.ErrUnmirrorableValue) {
		// The caller's argument value is at fault (a control character, a
		// non-integral integer), so name it as invalid input.
		return nil, fmt.Errorf("%w: tool %q: %w", vmcp.ErrInvalidInput, name, err)
	}
	// A malformed annotation. Defensive: ingestion already rejected this shape, so
	// reaching here is an internal inconsistency, not the caller's mistake.
	return nil, fmt.Errorf("tool %q has an invalid x-mcp-header annotation: %w", name, err)
}

// compositeErrorResult builds a tool-level error result for a failed workflow.
func compositeErrorResult(msg string) *vmcp.ToolCallResult {
	return &vmcp.ToolCallResult{
		Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: msg}},
		IsError: true,
	}
}
