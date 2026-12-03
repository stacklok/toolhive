// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/mcp"
)

func TestToolListMeta(t *testing.T) {
	t.Parallel()

	assert.Nil(t, Tool{Name: "t"}.ListMeta(), "a tool without the marker renders no _meta")

	got := Tool{SignIn: &SignInMarker{Server: "s", Provider: "p"}}.ListMeta()
	assert.Equal(t, map[string]any{
		SignInMetaKey: map[string]any{"server": "s", "provider": "p"},
	}, got)
	assert.True(t, strings.HasPrefix(SignInMetaKey, mcp.ToolHiveMetaPrefix),
		"the marker key must sit in the namespace that is stripped from backend results")
}
