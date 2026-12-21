// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package composer provides composite tool workflow execution for Virtual MCP Server.
package composer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

const (
	// defaultElicitationTimeout is the default timeout for elicitation requests.
	// This is a reasonable time for a human to see and respond to a prompt.
	defaultElicitationTimeout = 5 * time.Minute

	// maxElicitationTimeout is the maximum allowed timeout to prevent resource exhaustion attacks.
	// Per security review: prevents timeout bomb attacks where many elicitations with very long
	// timeouts accumulate in memory. Set to 10 minutes as a reasonable maximum for human response.
	maxElicitationTimeout = 10 * time.Minute

	// maxSchemaDepth is the maximum nesting depth for elicitation response content.
	// Per security review: prevents deeply nested structures. The schema itself is
	// bounded by vmcp.ValidateElicitationSchema, which only accepts a flat object;
	// a schema nested past this depth still also wraps ErrSchemaTooDeep.
	maxSchemaDepth = 10

	// maxResponseContentSize is the maximum size in bytes for user-provided response content.
	// Per security review: prevents memory exhaustion via large responses (100MB+ each).
	maxResponseContentSize = 1 * 1024 * 1024 // 1MB

	// elicitationActionAccept is the MCP protocol action for user acceptance.
	elicitationActionAccept = "accept"

	// elicitationActionDecline is the MCP protocol action for user decline.
	elicitationActionDecline = "decline"

	// elicitationActionCancel is the MCP protocol action for user cancel.
	elicitationActionCancel = "cancel"
)

var (
	// ErrElicitationTimeout is returned when an elicitation request times out.
	ErrElicitationTimeout = errors.New("elicitation request timed out")

	// ErrElicitationCancelled is returned when the user cancels the elicitation.
	ErrElicitationCancelled = errors.New("elicitation request was cancelled by user")

	// ErrElicitationDeclined is returned when the user declines the elicitation.
	ErrElicitationDeclined = errors.New("elicitation request was declined by user")

	// ErrSchemaTooLarge is wrapped when an elicitation schema exceeds the size limit.
	//
	// Deprecated: use vmcp.ErrElicitationSchemaTooLarge, which this aliases.
	ErrSchemaTooLarge = vmcp.ErrElicitationSchemaTooLarge

	// ErrSchemaTooDeep is returned when response content, or a schema, exceeds
	// nesting depth limits. A schema that does also wraps
	// vmcp.ErrInvalidElicitationSchema.
	ErrSchemaTooDeep = errors.New("schema nesting too deep")

	// ErrContentTooLarge is returned when response content exceeds size limits.
	ErrContentTooLarge = errors.New("response content too large")

	// ErrElicitationNotConfigured is returned when a workflow reaches an elicitation
	// step but the handler was constructed without a requester (nil). It converts
	// what would be a nil-pointer dereference into a clean, recoverable error.
	ErrElicitationNotConfigured = errors.New("elicitation requester not configured")
)

// DefaultElicitationHandler implements ElicitationProtocolHandler as a thin wrapper around the MCP SDK.
//
// This handler provides:
//   - SDK-agnostic abstraction layer (enables SDK migration)
//   - Security validation (timeout, schema subset and size, content size/depth)
//   - Error transformation (SDK errors → domain errors)
//   - Logging and observability
//
// The handler delegates JSON-RPC ID correlation to the underlying SDK, which handles it internally.
// We only provide validation, transformation, and abstraction.
//
// Per MCP 2025-06-18 spec: Elicitation is synchronous - send request, block, receive response.
//
// Thread-safety: Safe for concurrent calls. The underlying SDK session must be thread-safe.
type DefaultElicitationHandler struct {
	// requester drives elicitation through the domain seam. All translation
	// to/from the underlying SDK happens inside the requester implementation,
	// so this handler never references SDK types.
	requester vmcp.ElicitationRequester
}

// NewDefaultElicitationHandler creates a new SDK-agnostic elicitation handler.
//
// The requester parameter is the domain ElicitationRequester; the transport
// adapter (pkg/vmcp/server) implements it and is the sole point that translates
// to/from the underlying MCP SDK. Swapping SDKs requires no change here.
func NewDefaultElicitationHandler(requester vmcp.ElicitationRequester) *DefaultElicitationHandler {
	return &DefaultElicitationHandler{
		requester: requester,
	}
}

// RequestElicitation sends an elicitation request to the client and waits for response.
//
// This is a synchronous blocking call that:
//  1. Validates configuration and enforces security limits (timeout, schema subset and size)
//  2. Applies timeout constraints (default 5min, max 10min)
//  3. Delegates to the domain requester (the adapter handles JSON-RPC ID correlation via the SDK)
//  4. Validates response content size and depth
//  5. Transforms the requester result into the composer's response type
//
// Per security review: Enforces max timeout (10 minutes), the MCP elicitation schema subset with a
// 100KB size cap (vmcp.ValidateElicitationSchema), response content size (1MB) and response content
// depth (10 levels) to prevent resource exhaustion attacks.
//
// Per MCP 2025-06-18 spec: The SDK handles JSON-RPC ID correlation internally.
// The workflowID and stepID parameters are for logging/tracking only.
//
// Returns ElicitationResponse or error if validation fails, timeout occurs, or user declines/cancels.
func (h *DefaultElicitationHandler) RequestElicitation(
	ctx context.Context,
	workflowID string,
	stepID string,
	config *ElicitationConfig,
) (*ElicitationResponse, error) {
	slog.Debug("requesting elicitation", "workflow", workflowID, "step", stepID)

	// A nil requester means elicitation was never wired (e.g. the core was built
	// with a nil ElicitationRequester). Fail cleanly instead of dereferencing nil.
	if h.requester == nil {
		return nil, fmt.Errorf("%w: step %s", ErrElicitationNotConfigured, stepID)
	}

	// Validate configuration
	if err := validateConfig(config); err != nil {
		return nil, err
	}

	// Apply and validate timeout (security: prevent timeout bomb attacks)
	timeout := config.Timeout
	if timeout == 0 {
		timeout = defaultElicitationTimeout
	}
	if timeout > maxElicitationTimeout {
		slog.Warn("elicitation timeout exceeds maximum, capping to maximum",
			"timeout", timeout, "max", maxElicitationTimeout, "step", stepID)
		timeout = maxElicitationTimeout
	}

	// Refuse a schema outside the MCP elicitation subset or over the size cap
	// before it reaches the SDK: validating an accepted answer against a
	// self-referencing schema overflows the stack and kills vMCP. The step
	// fails, and the workflow failure log names the step and the cause.
	if err := vmcp.ValidateElicitationSchema(config.Schema); err != nil {
		// A schema nested past maxSchemaDepth also wraps ErrSchemaTooDeep, as
		// it did before the subset check, so errors.Is callers keep matching.
		if depthErr := validateSchemaDepth(config.Schema, 0, maxSchemaDepth); depthErr != nil {
			return nil, fmt.Errorf("invalid schema for step %s: %w (%w)", stepID, err, depthErr)
		}
		return nil, fmt.Errorf("invalid schema for step %s: %w", stepID, err)
	}

	// Create timeout context
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Build the domain elicitation request (form-mode only).
	// The adapter translates this to the SDK request and the SDK assigns the
	// JSON-RPC ID and handles correlation internally.
	req := vmcp.ElicitationRequest{
		Message:         config.Message,
		RequestedSchema: config.Schema,
	}

	slog.Debug("sending elicitation request", "step", stepID)

	// Call the requester (synchronous - blocks until response received or timeout).
	// The underlying SDK handles all JSON-RPC ID correlation internally.
	result, err := h.requester.RequestElicitation(reqCtx, req)
	if err != nil {
		// Check if timeout
		if errors.Is(err, context.DeadlineExceeded) {
			slog.Warn("elicitation timed out", "step", stepID, "timeout", timeout)
			return nil, fmt.Errorf("%w: step %s", ErrElicitationTimeout, stepID)
		}
		return nil, fmt.Errorf("elicitation request failed for step %s: %w", stepID, err)
	}

	// Validate response content size and depth (security: prevent memory exhaustion and template DoS)
	if result.Action == elicitationActionAccept {
		if err := validateContentSize(result.Content); err != nil {
			return nil, fmt.Errorf("invalid response content for step %s: %w", stepID, err)
		}
		if err := validateContentDepth(result.Content); err != nil {
			return nil, fmt.Errorf("invalid response content depth for step %s: %w", stepID, err)
		}
	}

	slog.Debug("received elicitation response", "step", stepID, "action", result.Action)

	// Transform the requester result into the composer's response type.
	// Note: result.Content is of type 'any', convert to map[string]any if present
	var content map[string]any
	if result.Content != nil {
		if contentMap, ok := result.Content.(map[string]any); ok {
			content = contentMap
		} else {
			// Unexpected content type - log and continue
			slog.Warn("elicitation response content is not a map", "step", stepID, "type", fmt.Sprintf("%T", result.Content))
		}
	}

	response := &ElicitationResponse{
		Action:     result.Action,
		Content:    content,
		ReceivedAt: time.Now(),
	}

	return response, nil
}

// validateConfig validates elicitation configuration.
func validateConfig(config *ElicitationConfig) error {
	if config == nil {
		return fmt.Errorf("elicitation config cannot be nil")
	}
	if config.Message == "" {
		return fmt.Errorf("elicitation message is required")
	}
	if config.Schema == nil {
		return fmt.Errorf("elicitation schema is required")
	}
	return nil
}

// validateSchemaDepth recursively validates the nesting depth of response content.
func validateSchemaDepth(obj any, depth, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: %d levels (max %d)", ErrSchemaTooDeep, depth, maxDepth)
	}

	switch v := obj.(type) {
	case map[string]any:
		for _, val := range v {
			if err := validateSchemaDepth(val, depth+1, maxDepth); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range v {
			if err := validateSchemaDepth(val, depth+1, maxDepth); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateContentSize validates that response content doesn't exceed size limits.
// Per security review: Prevents memory exhaustion via large responses (100MB+ each).
func validateContentSize(content any) error {
	if content == nil {
		return nil
	}

	data, err := json.Marshal(content)
	if err != nil {
		return fmt.Errorf("invalid content: %w", err)
	}

	if len(data) > maxResponseContentSize {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrContentTooLarge, len(data), maxResponseContentSize)
	}

	return nil
}

// validateContentDepth validates that response content doesn't exceed nesting depth limits.
// Per security review: Prevents deeply nested structures in elicitation responses that could
// cause template expansion DoS attacks when referenced in workflow templates.
// Uses the same depth limit as schemas (maxSchemaDepth = 10 levels).
func validateContentDepth(content any) error {
	if content == nil {
		return nil
	}
	return validateSchemaDepth(content, 0, maxSchemaDepth)
}
