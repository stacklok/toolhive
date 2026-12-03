// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/authz/authorizers"
)

func boolPtr(b bool) *bool { return &b }

// cachedHints returns the hints stored for a tool, or nil if the tool has none
// or was never listed.
func cachedHints(c *AnnotationCache, name string) *authorizers.ToolAnnotations {
	ann, _ := c.Lookup(name)
	return ann
}

// seedCache records one tool in the cache as a tools/list response would.
// A nil annotations argument records a listed tool that declares no hints.
func seedCache(c *AnnotationCache, name string, ann *authorizers.ToolAnnotations) {
	tool := mcp.Tool{Name: name}
	if ann != nil {
		tool.Annotations = mcp.ToolAnnotation{
			ReadOnlyHint:    ann.ReadOnlyHint,
			DestructiveHint: ann.DestructiveHint,
			IdempotentHint:  ann.IdempotentHint,
			OpenWorldHint:   ann.OpenWorldHint,
		}
	}
	c.SetFromToolsList([]mcp.Tool{tool})
}

func TestAnnotationCache_SetFromToolsListAndLookup(t *testing.T) {
	t.Parallel()

	type entry struct {
		hints  *authorizers.ToolAnnotations
		listed bool
	}
	destructive := mcp.ToolAnnotation{DestructiveHint: boolPtr(true)}
	readOnly := mcp.ToolAnnotation{ReadOnlyHint: boolPtr(true)}
	listedNoHints := entry{listed: true}

	tests := []struct {
		name  string
		lists [][]mcp.Tool // applied in order, like successive tools/list responses
		want  map[string]entry
	}{
		{
			name: "records hints of every listed tool",
			lists: [][]mcp.Tool{{
				{Name: "weather", Annotations: readOnly},
				{Name: "deploy", Annotations: mcp.ToolAnnotation{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}},
			}},
			want: map[string]entry{
				"weather": {&authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)}, true},
				"deploy":  {&authorizers.ToolAnnotations{DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)}, true},
			},
		},
		{
			name:  "tool with no hints is listed without hints",
			lists: [][]mcp.Tool{{{Name: "plain"}, {Name: "idem", Annotations: mcp.ToolAnnotation{IdempotentHint: boolPtr(false)}}}},
			want: map[string]entry{
				"plain": listedNoHints,
				"idem":  {&authorizers.ToolAnnotations{IdempotentHint: boolPtr(false)}, true},
			},
		},
		{
			name:  "title alone is not a hint",
			lists: [][]mcp.Tool{{{Name: "titled", Annotations: mcp.ToolAnnotation{Title: "Titled"}}}},
			want:  map[string]entry{"titled": listedNoHints},
		},
		{
			name:  "never-listed tool is not listed",
			lists: [][]mcp.Tool{{{Name: "plain"}}},
			want:  map[string]entry{"never-listed": {}},
		},
		{
			name: "later page merges with earlier page",
			lists: [][]mcp.Tool{
				{{Name: "page1", Annotations: destructive}},
				{{Name: "page2", Annotations: readOnly}},
			},
			want: map[string]entry{
				"page1": {&authorizers.ToolAnnotations{DestructiveHint: boolPtr(true)}, true},
				"page2": {&authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)}, true},
			},
		},
		{
			name: "entries absent from a later list are kept",
			lists: [][]mcp.Tool{
				{{Name: "weather", Annotations: readOnly}, {Name: "deploy", Annotations: destructive}},
				{{Name: "weather", Annotations: readOnly}},
			},
			want: map[string]entry{
				"deploy": {&authorizers.ToolAnnotations{DestructiveHint: boolPtr(true)}, true},
			},
		},
		{
			name: "empty and nil lists change nothing",
			lists: [][]mcp.Tool{
				{{Name: "deploy", Annotations: destructive}},
				{},
				nil,
			},
			want: map[string]entry{
				"deploy": {&authorizers.ToolAnnotations{DestructiveHint: boolPtr(true)}, true},
			},
		},
		{
			name: "re-list overwrites hints",
			lists: [][]mcp.Tool{
				{{Name: "tool", Annotations: readOnly}},
				{{Name: "tool", Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolPtr(false), DestructiveHint: boolPtr(true)}}},
			},
			want: map[string]entry{
				"tool": {&authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(false), DestructiveHint: boolPtr(true)}, true},
			},
		},
		{
			name: "re-list without hints leaves the tool listed with no hints",
			lists: [][]mcp.Tool{
				{{Name: "tool", Annotations: readOnly}},
				{{Name: "tool"}},
			},
			want: map[string]entry{"tool": listedNoHints},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cache := NewAnnotationCache()
			for _, list := range tc.lists {
				cache.SetFromToolsList(list)
			}
			for name, want := range tc.want {
				got, listed := cache.Lookup(name)
				assert.Equal(t, want.hints, got, "hints for %q", name)
				assert.Equal(t, want.listed, listed, "listed for %q", name)
			}
		})
	}
}

func TestAnnotationCache_DeprecatedGet(t *testing.T) {
	t.Parallel()

	hints := &authorizers.ToolAnnotations{ReadOnlyHint: boolPtr(true)}

	tests := []struct {
		name string
		seed func(c *AnnotationCache)
		want *authorizers.ToolAnnotations
	}{
		{"listed tool with hints", func(c *AnnotationCache) { seedCache(c, "tool", hints) }, hints},
		{"listed tool without hints", func(c *AnnotationCache) { seedCache(c, "tool", nil) }, nil},
		{"never-listed tool", func(*AnnotationCache) {}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := NewAnnotationCache()
			tc.seed(cache)
			want, _ := cache.Lookup("tool")
			assert.Equal(t, tc.want, cache.Get("tool"))
			assert.Same(t, want, cache.Get("tool"))
		})
	}

	var nilCache *AnnotationCache
	assert.Nil(t, nilCache.Get("tool"))
}

func TestAnnotationCache_DeprecatedSet(t *testing.T) {
	t.Parallel()

	hints := &authorizers.ToolAnnotations{DestructiveHint: boolPtr(false)}

	tests := []struct {
		name string
		ann  *authorizers.ToolAnnotations
	}{
		{"records the tool as listed with its hints", hints},
		{"nil records the tool as listed without hints", nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := NewAnnotationCache()
			cache.Set("tool", tc.ann)

			got, listed := cache.Lookup("tool")
			assert.True(t, listed)
			assert.Same(t, tc.ann, got)
			_, otherListed := cache.Lookup("other")
			assert.False(t, otherListed, "Set records only the named tool")
		})
	}

	var nilCache *AnnotationCache
	assert.NotPanics(t, func() { nilCache.Set("tool", hints) })
}

func TestAnnotationCache_NilSafety(t *testing.T) {
	t.Parallel()

	var cache *AnnotationCache

	// A nil cache has listed nothing, so callers apply the MCP defaults.
	got, listed := cache.Lookup("anything")
	assert.Nil(t, got)
	assert.False(t, listed)

	assert.NotPanics(t, func() {
		cache.SetFromToolsList([]mcp.Tool{
			{Name: "weather", Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolPtr(true)}},
		})
	})
}

func TestAnnotationCache_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	cache := NewAnnotationCache()
	const goroutines = 50

	var wg sync.WaitGroup
	wg.Add(goroutines * 2)
	for i := range goroutines {
		go func() {
			defer wg.Done()
			cache.SetFromToolsList([]mcp.Tool{
				{Name: "shared", Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolPtr(i%2 == 0)}},
				{Name: "plain"},
			})
		}()
		go func() {
			defer wg.Done()
			_, _ = cache.Lookup("shared")
			_, _ = cache.Lookup("plain")
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent SetFromToolsList and Lookup did not finish")
	}

	got, listed := cache.Lookup("shared")
	require.True(t, listed)
	require.NotNil(t, got)
	_, listed = cache.Lookup("plain")
	assert.True(t, listed)
}
