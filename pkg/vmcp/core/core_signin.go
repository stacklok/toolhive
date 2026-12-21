// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/callbinding"
)

// noSignInPendingResult is CallTool's answer to the sign-in tool name of a
// backend the caller has connected since the tool was listed.
func noSignInPendingResult(backendID string) *vmcp.ToolCallResult {
	return &vmcp.ToolCallResult{
		Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: fmt.Sprintf(
			"No sign-in is pending for %s. List tools again to use its tools; "+
				"a client that does not show them must reconnect.", backendID)}},
		BackendID: backendID,
	}
}

// unadvertisedCall returns the backend whose sign-in tool name is name
// when CallTool answers name, which agg does not advertise to identity, itself
// instead of with vmcp.ErrNotFound; "" otherwise. Only a caller without a
// call-bound token is answered, and only for the sign-in name of a backend that
// is not pending and that identity is admitted to (the answer does not tell a
// hidden backend from a missing one, unless a policy refuses the call, for
// example a backend-scoped forbid: the caller then gets an authorization error,
// as with real tool names). A call-bound token is never answered: the
// call-binding middleware refuses it before the core runs. Names are never
// matched by prefix.
func (c *coreVMCP) unadvertisedCall(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
) (string, error) {
	backendID := unadvertisedCallBackend(identity, agg, name)
	if backendID == "" {
		return "", nil
	}
	caps, err := c.admittedOn(ctx, identity, agg, backendID)
	if err != nil || caps == nil {
		return "", err
	}
	return backendID, nil
}

// unadvertisedCallBackend is unadvertisedCall before the admission check.
func unadvertisedCallBackend(
	identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
) string {
	if agg.SignInNames == nil {
		return ""
	}
	if identity != nil {
		if token, reason := callbinding.FromClaims(identity.Claims, nil); token != nil || reason != "" {
			return ""
		}
	}
	// Sign-in names are unique by construction (a shared name is recorded for
	// no backend), so the sorted pick only makes the result deterministic.
	for _, id := range slices.Sorted(maps.Keys(agg.SignInNames)) {
		if agg.SignInNames[id] == name && agg.Pending[id] == nil {
			return id
		}
	}
	return ""
}

// toolForAuthorization is the tool CheckToolCall and CallTool hand to
// authorizeToolCall for name: advertised (the entry found in the advertised
// view, or nil), else, for the sign-in name of a backend that is no longer
// pending, a stub naming that backend so a backend-scoped policy can match it.
// It is nil when neither applies. Admission still runs before any answer is
// given.
func toolForAuthorization(
	identity *auth.Identity, agg *aggregator.AggregatedCapabilities, advertised *vmcp.Tool, name string,
) *vmcp.Tool {
	if advertised != nil {
		return advertised
	}
	if backendID := unadvertisedCallBackend(identity, agg, name); backendID != "" {
		return &vmcp.Tool{Name: name, BackendID: backendID}
	}
	return nil
}

// answerUnadvertised is CallTool's answer to name, which agg does not
// advertise: noSignInPendingResult for the sign-in name of a backend that is no
// longer pending, vmcp.ErrBackendUnavailable for a configured composite that is
// withheld in this view (an unreachable step or an annotation contradiction),
// else vmcp.ErrNotFound. A withheld composite's name never runs the backend
// tool of the same name. A composite named like a sign-in tool never owns that
// name (withoutReservedNames), so that name stays not found.
func (c *coreVMCP) answerUnadvertised(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
	args map[string]any,
) (*vmcp.ToolCallResult, error) {
	backendID, err := c.unadvertisedCall(ctx, identity, agg, name)
	switch {
	case err != nil:
		return nil, err
	case backendID == "":
		_, configured := c.workflowDefs[name]
		if configured && !slices.Contains(slices.Collect(maps.Values(agg.SignInNames)), name) {
			return nil, fmt.Errorf("%w: composite tool %q cannot run now", vmcp.ErrBackendUnavailable, name)
		}
		return nil, fmt.Errorf("%w: tool %q", vmcp.ErrNotFound, name)
	}
	if err := requireNoSignInArgs(name, args); err != nil {
		return nil, err
	}
	return noSignInPendingResult(backendID), nil
}

// requireNoSignInArgs rejects a sign-in call that carries arguments: the
// sign-in tool takes none.
func requireNoSignInArgs(name string, args map[string]any) error {
	if len(args) > 0 {
		return fmt.Errorf("%w: sign-in tool %q takes no arguments", vmcp.ErrInvalidInput, name)
	}
	return nil
}

// answerSignIn is CallTool's answer to a sign-in tool, which never reaches its
// backend: the backend's delegated error, which asks the client to connect the
// provider, or noSignInPendingResult when the backend is no longer pending. The
// default aggregator lists a sign-in tool only for a backend pending in that
// same view, so the fallback guards custom aggregators.
func answerSignIn(agg *aggregator.AggregatedCapabilities, backendID string) (*vmcp.ToolCallResult, error) {
	if pending := agg.Pending[backendID]; pending != nil {
		return nil, pending
	}
	return noSignInPendingResult(backendID), nil
}
