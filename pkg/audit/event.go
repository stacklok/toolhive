// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// AuditEvent represents an audit event. It is the toolhive-core audit event
// type, so a value built here can be passed to toolhive-core and back without
// conversion.
//
// It is highly recommended to use the NewAuditEvent function to create
// audit events and set the required fields.
//
//nolint:revive // AuditEvent name is intentional for compatibility with auditevent library
type AuditEvent = coreaudit.AuditEvent

// EventMetadata contains metadata about the audit event. It is the
// toolhive-core type.
type EventMetadata = coreaudit.EventMetadata

// EventSource represents the source of an audit event. It is the
// toolhive-core type.
type EventSource = coreaudit.EventSource

// NewAuditEvent returns a new AuditEvent with an appropriately set AuditID and logging time.
func NewAuditEvent(
	eventType string,
	source EventSource,
	outcome string,
	subjects map[string]string,
	component string,
) *AuditEvent {
	return coreaudit.NewAuditEvent(eventType, source, outcome, subjects, component)
}

// Common event outcomes
const (
	// OutcomeSuccess indicates the event was successful
	OutcomeSuccess = coreaudit.OutcomeSuccess
	// OutcomeFailure indicates the event failed
	OutcomeFailure = coreaudit.OutcomeFailure
	// OutcomeError indicates the event resulted in an error
	OutcomeError = coreaudit.OutcomeError
	// OutcomeDenied indicates the event was denied (e.g., by authorization)
	OutcomeDenied = coreaudit.OutcomeDenied
	// OutcomeApplicationError indicates the HTTP transport succeeded but the
	// JSON-RPC response body contained an application-level error (e.g.,
	// expired tokens, backend failures, invalid parameters).
	OutcomeApplicationError = "application_error"
)

// Common source types
const (
	// SourceTypeNetwork indicates the event came from a network request
	SourceTypeNetwork = coreaudit.SourceTypeNetwork
	// SourceTypeLocal indicates the event came from a local source
	SourceTypeLocal = coreaudit.SourceTypeLocal
)

// Component name for ToolHive
const (
	// ComponentToolHive is the component name for ToolHive API audit events.
	// Note that events directed for an MCP server will have the name of the
	// MCP server as the component instead.
	ComponentToolHive = coreaudit.ComponentToolHive
)
