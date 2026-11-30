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

// UnadvertisedCallError is the vmcp.ErrNotFound LookupTool returns for a name
// it does not resolve but CallTool answers itself, without calling a backend,
// when sign-in tools are enabled: the sign-in tool name of a backend that is
// no longer pending, or, for a call-bound token, any name while the backend
// its entry names is pending. BackendID is the backend the answer is about,
// so the call-binding middleware can admit the call when it is the token's
// server. It unwraps to vmcp.ErrNotFound, so a caller that only checks for
// that sees no change.
type UnadvertisedCallError struct {
	Name      string
	BackendID string
}

func (e *UnadvertisedCallError) Error() string {
	return fmt.Sprintf("%s: tool %q", vmcp.ErrNotFound, e.Name)
}

func (*UnadvertisedCallError) Unwrap() error { return vmcp.ErrNotFound }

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

// unadvertisedCall decides whether CallTool answers name, which agg does not
// advertise to identity, itself instead of with vmcp.ErrNotFound. It returns
// the backend the answer is about and whether that backend is pending: a
// pending backend is answered with its delegated error, any other with
// noSignInPendingResult. It returns "" when the call is not found.
//
// CallTool and LookupTool both decide through here, so the call-binding
// middleware admits exactly the calls the core answers. Nothing is answered
// unless sign-in tools are enabled, and nothing about a backend identity is
// not admitted to (no item of it passes admission in agg), so the answer does
// not tell a hidden backend from a missing one:
//   - a call-bound token is answered about the backend its entry names only:
//     while it is pending, whatever name the entry carries (the entry was
//     signed for that server), and otherwise when name is its sign-in name;
//   - any other caller is answered only for the sign-in name of a backend that
//     is not pending. Names are never matched by prefix.
func (c *coreVMCP) unadvertisedCall(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
) (backendID string, pending bool, err error) {
	backendID, pending = unadvertisedCallBackend(identity, agg, name)
	if backendID == "" {
		return "", false, nil
	}
	caps, err := c.admittedOn(ctx, identity, agg, backendID)
	if err != nil || caps == nil {
		return "", false, err
	}
	return backendID, pending, nil
}

// unadvertisedCallBackend is unadvertisedCall before the admission check.
func unadvertisedCallBackend(
	identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
) (backendID string, pending bool) {
	if agg.SignInNames == nil {
		return "", false
	}
	if identity != nil {
		token, reason := callbinding.FromClaims(identity.Claims, nil)
		switch {
		case reason != "":
			return "", false
		case token != nil:
			if token.Entry.IsList() {
				return "", false
			}
			server := token.Entry.Server
			if agg.Pending[server] != nil {
				return server, true
			}
			if signIn, ok := agg.SignInNames[server]; ok && signIn == name {
				return server, false
			}
			return "", false
		}
	}
	for _, id := range slices.Sorted(maps.Keys(agg.SignInNames)) {
		if agg.SignInNames[id] == name && agg.Pending[id] == nil {
			return id, false
		}
	}
	return "", false
}

// toolForAuthorization is the tool CheckToolCall and CallTool hand to
// authorizeToolCall for name: advertised (the entry found in the advertised
// view, or nil), else, for a name that is not advertised but that CallTool may
// answer for a backend, a stub naming that backend so a backend-scoped policy
// can match it. It is nil when neither applies. Admission still runs before
// any answer is given.
func toolForAuthorization(
	identity *auth.Identity, agg *aggregator.AggregatedCapabilities, advertised *vmcp.Tool, name string,
) *vmcp.Tool {
	if advertised != nil {
		return advertised
	}
	if backendID, _ := unadvertisedCallBackend(identity, agg, name); backendID != "" {
		return &vmcp.Tool{Name: name, BackendID: backendID}
	}
	return nil
}

// answerUnadvertised is CallTool's answer to name, which agg does not
// advertise: the answer unadvertisedCall decides, or vmcp.ErrNotFound.
func (c *coreVMCP) answerUnadvertised(
	ctx context.Context, identity *auth.Identity, agg *aggregator.AggregatedCapabilities, name string,
) (*vmcp.ToolCallResult, error) {
	backendID, pending, err := c.unadvertisedCall(ctx, identity, agg, name)
	switch {
	case err != nil:
		return nil, err
	case backendID == "":
		return nil, fmt.Errorf("%w: tool %q", vmcp.ErrNotFound, name)
	case pending:
		return nil, agg.Pending[backendID]
	}
	return noSignInPendingResult(backendID), nil
}

// answerSignIn is CallTool's answer to a sign-in tool, which never reaches its
// backend: the backend's delegated error, which asks the client to connect the
// provider, or noSignInPendingResult when the backend is no longer pending.
func answerSignIn(agg *aggregator.AggregatedCapabilities, backendID string) (*vmcp.ToolCallResult, error) {
	if pending := agg.Pending[backendID]; pending != nil {
		return nil, pending
	}
	return noSignInPendingResult(backendID), nil
}
