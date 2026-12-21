// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authorizers

import (
	"context"
)

// MCPFeature represents an MCP feature type.
// In the MCP protocol, ToolHive authorizes tools, prompts, resources, skills, and events.
// - Tools: Allow models to call functions in external systems
// - Prompts: Provide structured templates for interacting with language models
// - Resources: Share data that provides context to language models
// - Skills: Package reusable MCP capabilities
// - Events: Event types a client can receive through the MCP Events extension
type MCPFeature string

const (
	// MCPFeatureTool represents the MCP tool feature.
	MCPFeatureTool MCPFeature = "tool"
	// MCPFeaturePrompt represents the MCP prompt feature.
	MCPFeaturePrompt MCPFeature = "prompt"
	// MCPFeatureResource represents the MCP resource feature.
	MCPFeatureResource MCPFeature = "resource"
	// MCPFeatureSkill represents the MCP skill feature.
	MCPFeatureSkill MCPFeature = "skill"
	// MCPFeatureEvent represents an event type of the MCP Events extension.
	MCPFeatureEvent MCPFeature = "event"
)

// MCPOperation represents an operation on an MCP feature.
// Each feature supports different operations:
// - List: Get a list of available items (tools, prompts, resources)
// - Get: Get a specific prompt
// - Call: Call a specific tool
// - Read: Read a specific resource
// - Subscribe: Receive a specific event type (poll, stream, or webhook)
type MCPOperation string

const (
	// MCPOperationList represents a list operation.
	MCPOperationList MCPOperation = "list"
	// MCPOperationGet represents a get operation.
	MCPOperationGet MCPOperation = "get"
	// MCPOperationCall represents a call operation.
	MCPOperationCall MCPOperation = "call"
	// MCPOperationRead represents a read operation.
	MCPOperationRead MCPOperation = "read"
	// MCPOperationSubscribe represents receiving an event type, whichever
	// delivery mode the client uses.
	MCPOperationSubscribe MCPOperation = "subscribe"
)

//go:generate go run go.uber.org/mock/mockgen -destination=mocks/mock_authorizer.go -package=mocks github.com/stacklok/toolhive/pkg/authz/authorizers Authorizer

// Authorizer defines the interface for making authorization decisions.
// Implementations of this interface evaluate whether a given operation on an MCP feature
// should be permitted, based on JWT claims and the specific resource being accessed.
type Authorizer interface {
	AuthorizeWithJWTClaims(
		ctx context.Context,
		feature MCPFeature,
		operation MCPOperation,
		resourceID string,
		arguments map[string]interface{},
	) (bool, error)
}
