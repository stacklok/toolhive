// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"fmt"
	"maps"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

// CheckToolCall runs the CallTool admission decision without invoking the tool.
// It fetches its own aggregated view (the tool decision sources annotations from
// the advertised set, and composites must be included) and delegates to the shared
// authorizeToolCall helper, so a pre-flight gate and the call path enforce the same
// decision from one source.
//
// The gated allowed-call flow thus aggregates twice (once here, once in CallTool);
// this is intentional and cheap in practice — the Serve-layer CachingAggregator
// (30s TTL) turns the second view into a cache hit (vmcp anti-patterns #8/#9: the
// core does not cache, Serve does). That does not hold while a backend is
// pending and sign-in tools are on: such a view is not cached, so each of the
// two aggregations queries every backend. identity is never logged.
func (c *coreVMCP) CheckToolCall(ctx context.Context, identity *auth.Identity, name string, args map[string]any) error {
	ctx = withExplicitIdentity(ctx, identity)

	// Clone args before handing them to the admission seam, matching CallTool's
	// copy-before-mutating-caller-input discipline (the caller's map — here the
	// parsed request's Arguments, shared via context — must not be mutated).
	args = maps.Clone(args)
	agg, err := c.aggregatedView(ctx)
	if err != nil {
		// An aggregation failure is a transport/plumbing error, NOT an authorization
		// denial — return it unwrapped so the gate admits and the call path surfaces
		// it through existing mapping, rather than converting infra faults into 403s.
		return err
	}
	// Prepare a composite tool's arguments as CallTool does, so the two decide
	// on the same arguments.
	composites := c.accessibleComposites(agg)
	_, args = compositeCallArgs(composites, name, args)
	return c.authorizeToolCall(ctx, identity, name, args,
		toolForAuthorization(identity, agg, findAdvertisedTool(c.advertisedToolsWith(agg, composites), name), name))
}

// CheckResourceRead runs the ReadResource admission decision without reading the
// resource. It needs no aggregated view (the URI alone identifies the decision),
// so it works even when the aggregator is failing. identity is never logged.
func (c *coreVMCP) CheckResourceRead(ctx context.Context, identity *auth.Identity, uri string) error {
	ctx = withExplicitIdentity(ctx, identity)

	return c.authorizeResourceRead(ctx, identity, uri)
}

// CheckPromptGet runs the GetPrompt admission decision without retrieving the
// prompt. It needs no aggregated view (the name alone identifies the decision),
// so it works even when the aggregator is failing. identity is never logged.
func (c *coreVMCP) CheckPromptGet(ctx context.Context, identity *auth.Identity, name string) error {
	ctx = withExplicitIdentity(ctx, identity)

	return c.authorizePromptGet(ctx, identity, name)
}

// authorizeToolCall runs the CALL-side admission decision for name with args,
// sourcing the tool's annotations from the caller-supplied advertised entry so
// annotation-gated policies evaluate. It returns nil when allowed and an error
// wrapping vmcp.ErrAuthorizationFailed on deny AND on an authorizer error (fail
// closed), classified so the Serve adapter can distinguish it from a transport
// failure via errors.Is — mirroring the live authorizeAndServe. The underlying
// error is preserved in the chain for server-side diagnostics.
//
// This is the single source of truth for the tool-call decision: both CallTool
// (before dispatch) and CheckToolCall (pre-flight) resolve the tool the same way
// (findAdvertisedTool over the advertised view) and hand it here, so the two
// cannot drift. args is treated as read-only.
//
// tool is nil when name is absent from the advertised set and no sign-in answer
// is possible for it; the decision then runs against a bare stub carrying only
// the name, which admission evaluates with the MCP default hints, so a
// hint-based forbid applies to it. For the sign-in name of a backend that is no
// longer pending (toolForAuthorization), tool is a stub that carries that
// backend, and the scope check runs as for an advertised tool. CallTool rejects
// an absent name outright but only AFTER this call: the denial must win over
// not-found (see CallTool).
func (c *coreVMCP) authorizeToolCall(
	ctx context.Context,
	identity *auth.Identity,
	name string,
	args map[string]any,
	tool *vmcp.Tool,
) error {
	if err := refusedAfterExpiry(identity, "tool", name); err != nil {
		return err
	}
	advertised := tool != nil
	if tool == nil {
		tool = &vmcp.Tool{Name: name}
	}
	if allowed, err := c.admission.AllowToolCall(ctx, identity, tool, args); err != nil {
		return fmt.Errorf("%w: tool %q: %w", vmcp.ErrAuthorizationFailed, name, err)
	} else if !allowed {
		return fmt.Errorf("%w: tool %q", vmcp.ErrAuthorizationFailed, name)
	}
	if advertised {
		return c.scopeAuthorization.Check(identity, name)
	}
	return nil
}

// authorizeResourceRead runs the read-side admission decision for uri, mirroring
// ListResources' filter for the single read. Resources carry no annotations, so
// the URI alone identifies the decision — it needs no aggregated view. An
// authorizer error fails closed, classified as ErrAuthorizationFailed (see
// authorizeToolCall). Shared by ReadResource and CheckResourceRead.
func (c *coreVMCP) authorizeResourceRead(ctx context.Context, identity *auth.Identity, uri string) error {
	if err := refusedAfterExpiry(identity, "resource", ""); err != nil {
		return err
	}
	allowed, err := c.admission.AllowResourceRead(ctx, identity, &vmcp.Resource{URI: uri})
	return resourceReadDecisionError(uri, allowed, err)
}

// authorizeResourceTemplateRead is authorizeResourceRead for a completion on a
// resource template: the string is a template, not a concrete URI, so admission
// applies its template check instead of the canonical-form check.
func (c *coreVMCP) authorizeResourceTemplateRead(ctx context.Context, identity *auth.Identity, tmpl string) error {
	if err := refusedAfterExpiry(identity, "resource template", ""); err != nil {
		return err
	}
	allowed, err := c.admission.AllowResourceTemplateRead(ctx, identity, &vmcp.ResourceTemplate{URITemplate: tmpl})
	return resourceReadDecisionError(tmpl, allowed, err)
}

// resourceReadDecisionError maps a resource admission decision to nil (allowed)
// or an error wrapping ErrAuthorizationFailed. An over-length URI is never echoed.
func resourceReadDecisionError(uri string, allowed bool, err error) error {
	overCap := len(uri) > vmcp.MaxResourceURILength
	if err != nil {
		if overCap {
			return fmt.Errorf("%w: resource URI exceeds %d bytes: %w", vmcp.ErrAuthorizationFailed, vmcp.MaxResourceURILength, err)
		}
		return fmt.Errorf("%w: resource %q: %w", vmcp.ErrAuthorizationFailed, uri, err)
	}
	if !allowed {
		if overCap {
			return fmt.Errorf("%w: resource URI exceeds %d bytes", vmcp.ErrAuthorizationFailed, vmcp.MaxResourceURILength)
		}
		return fmt.Errorf("%w: resource %q", vmcp.ErrAuthorizationFailed, uri)
	}
	return nil
}

// authorizePromptGet runs the get-side admission decision for name, mirroring
// ListPrompts' filter for the single get. Prompts carry no annotations, so the
// name alone identifies the decision — it needs no aggregated view. An authorizer
// error fails closed, classified as ErrAuthorizationFailed (see authorizeToolCall).
// Shared by GetPrompt and CheckPromptGet.
func (c *coreVMCP) authorizePromptGet(ctx context.Context, identity *auth.Identity, name string) error {
	if err := refusedAfterExpiry(identity, "prompt", name); err != nil {
		return err
	}
	if allowed, err := c.admission.AllowPromptGet(ctx, identity, &vmcp.Prompt{Name: name}); err != nil {
		return fmt.Errorf("%w: prompt %q: %w", vmcp.ErrAuthorizationFailed, name, err)
	} else if !allowed {
		return fmt.Errorf("%w: prompt %q", vmcp.ErrAuthorizationFailed, name)
	}
	return nil
}

// refusedAfterExpiry refuses, with an error wrapping ErrAuthorizationFailed,
// an identity whose access token the validator accepted after it expired
// (auth.WithExpiredTokenAdmission): such a token may only send the messages of
// a call already running, never start a call, read or get. The server's
// call-binding middleware refuses these requests first; every admission
// decision repeats the refusal, so the pre-dispatch gates of both revisions and
// dispatch hold it too. name is the capability's name, or "" when it must not
// be echoed.
func refusedAfterExpiry(identity *auth.Identity, kind, name string) error {
	if identity == nil || identity.AdmittedAfterExpiry.IsZero() {
		return nil
	}
	if name == "" {
		return fmt.Errorf("%w: %s: the access token has expired", vmcp.ErrAuthorizationFailed, kind)
	}
	return fmt.Errorf("%w: %s %q: the access token has expired", vmcp.ErrAuthorizationFailed, kind, name)
}
