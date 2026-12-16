// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestLimiterKeys checks that the key encoding is injective across kinds and
// decodes back to the tool name, including names that look like encoded keys.
func TestLimiterKeys(t *testing.T) {
	t.Parallel()

	names := []string{"", "search", "a:b", "event:", "event:x", "tool:", "tool:x", "tool:event:x", "event:tool:x"}
	seen := make(map[string]string)
	for _, name := range names {
		for kind, key := range map[string]string{"tool": toolKey(name), "event": EventKey(name)} {
			owner := kind + " " + name
			if other, dup := seen[key]; dup {
				t.Errorf("key %q is shared by %q and %q", key, other, owner)
			}
			seen[key] = owner
		}

		got, isTool := ToolNameFromKey(toolKey(name))
		assert.True(t, isTool, "toolKey(%q) must decode as a tool", name)
		assert.Equal(t, name, got, "toolKey(%q) must decode to the name", name)

		got, isTool = ToolNameFromKey(EventKey(name))
		assert.False(t, isTool, "EventKey(%q) must not decode as a tool", name)
		assert.Empty(t, got)
	}

	// Ordinary tool names keep their pre-existing key.
	assert.Equal(t, "search", toolKey("search"))
}

// TestToolNameFromKeyRejectsUnbuiltEscapes checks that a "tool:" key whose
// rest has no reserved prefix, which toolKey never builds, is not a tool, so
// a caller passing a raw name cannot reach another tool's rule with it.
func TestToolNameFromKeyRejectsUnbuiltEscapes(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"tool:", "tool:x", "tool:search", "tool:tool"} {
		name, isTool := ToolNameFromKey(key)
		assert.False(t, isTool, "key %q", key)
		assert.Empty(t, name, "key %q", key)
	}
}
