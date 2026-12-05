// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package groups provides functionality for managing logical groupings of MCP servers.
// It includes types and interfaces for creating, retrieving, listing, and deleting groups.
package groups

import "github.com/stacklok/toolhive/pkg/groups/types"

// DefaultGroup is the name of the default group for workloads
const DefaultGroup = types.DefaultGroup

// Group represents a logical grouping of MCP servers.
type Group = types.Group

// Manager defines the interface for managing groups of MCP servers.
type Manager = types.Manager
