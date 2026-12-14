// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/yosida95/uritemplate/v3"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// sessionRouter is a Router implementation backed directly by a RoutingTable,
// requiring no request context to resolve capabilities. It is used by
// per-session workflow engines so that composite tool execution does not depend
// on the discovery middleware injecting DiscoveredCapabilities into the context.
type sessionRouter struct {
	routingTable *vmcp.RoutingTable

	// resourceTemplates is the aggregated resource-template table pre-sorted by
	// template string with each template pre-parsed. These are invariant for a
	// given routing table, so they are computed once at construction rather than
	// re-sorted and re-parsed on every RouteResource miss.
	resourceTemplates []compiledResourceTemplate
}

// compiledResourceTemplate pairs an aggregated resource-template entry with its
// pre-parsed RFC 6570 template for matchResourceTemplate.
type compiledResourceTemplate struct {
	tmpl   *uritemplate.Template
	target *vmcp.BackendTarget
}

// NewSessionRouter creates a Router that routes from the provided RoutingTable
// without reading the request context. This is the preferred router for
// composite tool workflow engines because it couples routing to the session
// rather than to middleware-managed context values.
func NewSessionRouter(rt *vmcp.RoutingTable) Router {
	return &sessionRouter{routingTable: rt, resourceTemplates: compileResourceTemplates(rt)}
}

// compileResourceTemplates builds the sorted, pre-parsed resource-template list
// for a routing table. Template keys are sorted so that when overlapping
// templates match the same URI (e.g. a greedy "{+path}" template alongside a
// more specific one) the first-match winner is deterministic and stable across
// runs. A template string that fails to parse is dropped here (logged once)
// rather than on every routing miss.
func compileResourceTemplates(rt *vmcp.RoutingTable) []compiledResourceTemplate {
	if rt == nil || len(rt.ResourceTemplates) == 0 {
		return nil
	}
	tmplStrs := make([]string, 0, len(rt.ResourceTemplates))
	for tmplStr := range rt.ResourceTemplates {
		tmplStrs = append(tmplStrs, tmplStr)
	}
	sort.Strings(tmplStrs)

	compiled := make([]compiledResourceTemplate, 0, len(tmplStrs))
	for _, tmplStr := range tmplStrs {
		tmpl, err := uritemplate.New(tmplStr)
		if err != nil {
			slog.Warn("skipping invalid resource URI template during routing",
				"template", tmplStr, "error", err)
			continue
		}
		compiled = append(compiled, compiledResourceTemplate{
			tmpl:   tmpl,
			target: rt.ResourceTemplates[tmplStr],
		})
	}
	return compiled
}

// ResolveToolRef resolves a composite-tool step reference ("{workloadID}.{toolName}")
// to its routing-table key, returning ok=false when the reference does not
// resolve. It is the shared primitive behind both composite-tool accessibility
// filtering (compositetools.isToolStepAccessible) and per-step annotation
// resolution (core.stepAnnotationResolver), so the two paths cannot drift.
//
// rt may be nil (returns "", false). A reference is first checked for the dot
// convention "{workloadID}.{originalCapabilityName}": the longest part of it
// that precedes a dot and is a known workload (rt.WorkloadIDs, or the workload
// of any target in rt.Tools) is the named workload. Every dot is tried because
// CLI workload names may contain dots; a leading dot never yields a workload.
//
//  1. No known workload: the reference must be an exact key, the
//     resolved/conflict-resolved name stored in rt.Tools (e.g.
//     "my-backend_echo" under the prefix strategy).
//  2. A known workload: the reference resolves only to that workload's tools,
//     either an exact key it owns (the prefix strategy with a "{workload}."
//     format advertises such names) or the one tool whose original capability
//     name follows the workload's dot. An exact key owned by any other backend
//     is never returned, even when the named workload has no routing entries
//     (it is unhealthy, or a configured member that is not registered), so a
//     backend cannot take a step meant for another one by advertising a tool
//     literally named "{otherWorkload}.{tool}". Only the longest workload
//     counts, whatever its health: with workloads "my" and "my.server",
//     "my.server.tool" always means my.server's "tool" and never a tool of
//     "my" named "server.tool".
func ResolveToolRef(rt *vmcp.RoutingTable, stepTool string) (resolvedName string, ok bool) {
	if rt == nil || rt.Tools == nil || stepTool == "" {
		return "", false
	}

	workload, capName := namedWorkload(rt, stepTool)
	if workload == "" {
		if _, exists := rt.Tools[stepTool]; exists {
			return stepTool, true
		}
		return "", false
	}

	if target, exists := rt.Tools[stepTool]; exists && target.WorkloadID == workload {
		return stepTool, true
	}

	match := ""
	for name, target := range rt.Tools {
		if target.WorkloadID != workload || target.GetBackendCapabilityName(name) != capName {
			continue
		}
		if match != "" {
			// Two candidates: the reference is ambiguous, refuse it.
			return "", false
		}
		match = name
	}
	return match, match != ""
}

// PassedOverKeyOwner reports the workload owning the routing key stepTool when
// ResolveToolRef refuses that exact key because stepTool names a different
// known workload (named), so a caller can say why a step lost the key.
func PassedOverKeyOwner(rt *vmcp.RoutingTable, stepTool string) (owner, named string, ok bool) {
	if rt == nil {
		return "", "", false
	}
	target, exists := rt.Tools[stepTool]
	if !exists || target == nil {
		return "", "", false
	}
	named, _ = namedWorkload(rt, stepTool)
	if named == "" || named == target.WorkloadID {
		return "", "", false
	}
	return target.WorkloadID, named, true
}

// namedWorkload returns the longest known workload that stepTool names before
// one of its dots, and the capability name that follows that dot.
func namedWorkload(rt *vmcp.RoutingTable, stepTool string) (workload, capName string) {
	for i := strings.LastIndexByte(stepTool, '.'); i > 0; i = strings.LastIndexByte(stepTool[:i], '.') {
		if isKnownWorkload(rt, stepTool[:i]) {
			return stepTool[:i], stepTool[i+1:]
		}
	}
	return "", ""
}

// isKnownWorkload reports whether id is a workload in rt's aggregated view.
func isKnownWorkload(rt *vmcp.RoutingTable, id string) bool {
	if _, ok := rt.WorkloadIDs[id]; ok {
		return true
	}
	for _, target := range rt.Tools {
		if target.WorkloadID == id {
			return true
		}
	}
	return false
}

// RouteTool resolves a tool name to its backend target using the session's
// routing table directly. Resolution is delegated to ResolveToolRef so this
// path cannot drift from composite-tool accessibility filtering.
//
// Two naming conventions are supported:
//
//  1. Exact key: the resolved/conflict-resolved name stored in the routing
//     table (e.g. "my-backend_echo" after prefix conflict resolution).
//
//  2. Dot convention "{workloadID}.{toolName}": the tool name is the original
//     backend capability name and the workload ID is the prefix. This mirrors
//     the isToolStepAccessible logic used when registering composite tools and
//     lets workflow step definitions remain stable regardless of the conflict
//     resolution strategy in use.
//
// The dot convention is necessary because composite workflow steps reference
// tools by their pre-conflict-resolution name (e.g. "my-backend.echo"), while
// the routing table may store them under a prefixed key ("my-backend_echo").
// When a part before a dot names a known workload, only the longest such
// workload's tools are considered (see ResolveToolRef).
func (r *sessionRouter) RouteTool(_ context.Context, toolName string) (*vmcp.BackendTarget, error) {
	resolvedName, ok := ResolveToolRef(r.routingTable, toolName)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrToolNotFound, toolName)
	}
	return r.routingTable.Tools[resolvedName], nil
}

// ResolveToolName returns the routing table key (conflict-resolved name) that
// ResolveToolRef resolves toolName to. An exact key is returned only when
// ResolveToolRef accepts it: a key owned by another backend than the workload
// toolName names is not. Falls back to returning toolName unchanged when the
// routing table is absent or the name cannot be resolved (pass-through
// semantics, consistent with the Router interface contract).
func (r *sessionRouter) ResolveToolName(_ context.Context, toolName string) string {
	if n, ok := ResolveToolRef(r.routingTable, toolName); ok {
		return n
	}
	return toolName
}

// RouteResource resolves a resource URI to its backend target using the
// session's routing table directly.
//
// Resolution order:
//
//  1. Exact match against the aggregated concrete resources.
//  2. Exact match against an aggregated resource-template string.
//  3. Reject a URI over MaxResourceURILength before expansion matching.
//  4. Match a concrete URI against the aggregated resource templates (RFC 6570).
//     This lets a client read a templated resource (e.g.
//     "file:///logs/2025-01-01.txt" matching "file:///logs/{date}.txt") through
//     the ordinary resources/read path without a dedicated template read method.
//     Matching stops once ctx is done, and ctx's error is returned.
func (r *sessionRouter) RouteResource(ctx context.Context, uri string) (*vmcp.BackendTarget, error) {
	if r.routingTable != nil {
		// Fast path: exact concrete-resource match.
		if target, exists := r.routingTable.Resources[uri]; exists {
			return target, nil
		}
		// Exact template-string match: per the MCP spec a completion/complete with a
		// ref/resource (and resources/subscribe on a templated resource) carries the
		// URI TEMPLATE string itself (e.g. "file:///logs/{date}.txt"), not an
		// expanded URI. A template does not match its own template string, so look
		// the string up directly before falling back to template expansion.
		if target, exists := r.routingTable.ResourceTemplates[uri]; exists {
			return target, nil
		}
	}
	// Template matching is superlinear in URI length and uncancellable, so refuse
	// to run it on an oversize client URI. Log the length, never the URI.
	if len(uri) > vmcp.MaxResourceURILength {
		slog.Warn("rejecting resource URI over length cap before template matching",
			"length", len(uri), "max", vmcp.MaxResourceURILength)
		return nil, fmt.Errorf("%w: URI exceeds %d bytes", ErrResourceNotFound, vmcp.MaxResourceURILength)
	}
	// Fallback: match the URI against the aggregated resource templates.
	if target := r.matchResourceTemplate(ctx, uri); target != nil {
		return target, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %s", ErrResourceNotFound, uri)
}

// matchResourceTemplate returns the backend target for the first precompiled
// resource template whose RFC 6570 expansion matches uri, or nil when none
// match. First-match wins over the sorted template keys (see
// compileResourceTemplates). It stops and returns nil once ctx is done, so a
// cancelled request does not keep matching the rest of the templates; the
// caller reports ctx's error in that case.
func (r *sessionRouter) matchResourceTemplate(ctx context.Context, uri string) *vmcp.BackendTarget {
	// Matcher cost grows faster than linearly with input length and the client
	// controls uri, so an oversized URI fails closed as not-found.
	if len(uri) > vmcp.MaxResourceURILength {
		return nil
	}
	for i := range r.resourceTemplates {
		if ctx.Err() != nil {
			return nil
		}
		// Match returns non-nil Values on a match, nil otherwise.
		if r.resourceTemplates[i].tmpl.Match(uri) != nil {
			return r.resourceTemplates[i].target
		}
	}
	return nil
}

// RoutePrompt resolves a prompt name to its backend target using the session's
// routing table directly.
func (r *sessionRouter) RoutePrompt(_ context.Context, name string) (*vmcp.BackendTarget, error) {
	if r.routingTable == nil || r.routingTable.Prompts == nil {
		return nil, fmt.Errorf("%w: %s", ErrPromptNotFound, name)
	}
	target, exists := r.routingTable.Prompts[name]
	if !exists {
		return nil, fmt.Errorf("%w: %s", ErrPromptNotFound, name)
	}
	return target, nil
}
