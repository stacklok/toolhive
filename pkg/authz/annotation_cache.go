// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"sync"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
)

// AnnotationCache stores tool annotations indexed by tool name.
// It is safe for concurrent use and nil-safe: calling methods on a nil
// *AnnotationCache is a no-op that returns zero values.
//
// The cache is populated from tools/list responses (via SetFromToolsList)
// and read during tools/call authorization (via Lookup). This bridges the gap
// between the two separate HTTP requests: annotations are visible in the
// tools/list response but absent from the tools/call request body.
//
// One cache holds the hints of one MCP session: the authorization middleware
// keeps a cache per session (see sessionAnnotations), and code that builds its
// own cache must scope it the same way.
//
// Each tools/list response is merged into the cache; nothing is evicted. A
// tool is recorded even if it declares no hints, so a Lookup miss means only
// that this cache has never seen the tool in a tools/list response. The cache
// is bounded by the tool set of the backend.
//
// The cache stores hints as declared. It does not apply the MCP defaults; the
// middleware does that for every tools/call, listed or not.
type AnnotationCache struct {
	mu    sync.RWMutex
	tools map[string]*authorizers.ToolAnnotations
}

// NewAnnotationCache creates a new empty annotation cache.
func NewAnnotationCache() *AnnotationCache {
	return &AnnotationCache{
		tools: make(map[string]*authorizers.ToolAnnotations),
	}
}

// Lookup returns the cached hints for a tool and whether the tool has been
// listed. A listed tool that declares no hints returns (nil, true). A tool
// that was never listed returns (nil, false). A nil cache has listed nothing,
// so it returns (nil, false) for every name.
//
// The returned hints are exactly what the tools/list response declared. The
// authorization middleware fills in the MCP default for every missing hint
// (see authorizers.WithMCPDefaults) before it authorizes a tools/call.
// Callers must not modify the returned value, because it is shared.
func (c *AnnotationCache) Lookup(toolName string) (ann *authorizers.ToolAnnotations, listed bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	ann, listed = c.tools[toolName]
	return ann, listed
}

// Get returns the cached hints for a tool, as Lookup does, without reporting
// whether the tool was listed. It returns nil for a tool that declares no
// hints and for a tool that was never listed.
//
// Deprecated: Use Lookup, which tells the two nil cases apart. Get will be
// removed in a future release.
func (c *AnnotationCache) Get(toolName string) *authorizers.ToolAnnotations {
	ann, _ := c.Lookup(toolName)
	return ann
}

// Set records one tool as listed with the given hints. A nil annotations
// records a listed tool that declares no hints. The cache keeps the pointer
// and does not modify it. It is a no-op if the cache is nil.
//
// Deprecated: Use SetFromToolsList, which records tools as a tools/list
// response declares them. Set will be removed in a future release.
func (c *AnnotationCache) Set(toolName string, annotations *authorizers.ToolAnnotations) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tools[toolName] = annotations
}

// SetFromToolsList merges the tools of a tools/list response into the cache.
// Tools in the response are added or overwritten with their current hints;
// tools absent from the response keep their entries. Tools that declare no
// hints are recorded with a nil entry so Lookup can tell them from tools
// that were never listed.
//
// This method is a no-op if the cache is nil.
func (c *AnnotationCache) SetFromToolsList(tools []mcp.Tool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range tools {
		var entry *authorizers.ToolAnnotations
		if ann := &tools[i].Annotations; hasAnyHint(ann) {
			entry = convertMCPAnnotation(ann)
		}
		c.tools[tools[i].Name] = entry
	}
}

// hasAnyHint reports whether the MCP tool annotation has at least one
// non-nil hint field.
func hasAnyHint(ann *mcp.ToolAnnotation) bool {
	return ann.ReadOnlyHint != nil ||
		ann.DestructiveHint != nil ||
		ann.IdempotentHint != nil ||
		ann.OpenWorldHint != nil
}

// convertMCPAnnotation converts an mcp-go ToolAnnotation to the authz
// ToolAnnotations type used by authorizers. Only hint fields are copied;
// the Title field is intentionally omitted because authorizers only use
// hints for policy decisions.
func convertMCPAnnotation(ann *mcp.ToolAnnotation) *authorizers.ToolAnnotations {
	return &authorizers.ToolAnnotations{
		ReadOnlyHint:    ann.ReadOnlyHint,
		DestructiveHint: ann.DestructiveHint,
		IdempotentHint:  ann.IdempotentHint,
		OpenWorldHint:   ann.OpenWorldHint,
	}
}
