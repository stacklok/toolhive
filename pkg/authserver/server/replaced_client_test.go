// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReplacedClient(t *testing.T) {
	t.Parallel()

	t.Run("nothing recorded reports no replacement", func(t *testing.T) {
		t.Parallel()
		_, rec := ContextWithReplacedClient(context.Background())
		id, replaced := rec.AuthenticatedID()
		assert.False(t, replaced)
		assert.Empty(t, id)
	})
	t.Run("records the authenticated client", func(t *testing.T) {
		t.Parallel()
		ctx, rec := ContextWithReplacedClient(context.Background())
		RecordReplacedClient(ctx, "registered-client")
		id, replaced := rec.AuthenticatedID()
		assert.True(t, replaced)
		assert.Equal(t, "registered-client", id)
	})
	t.Run("records a replacement with no authenticated client", func(t *testing.T) {
		t.Parallel()
		ctx, rec := ContextWithReplacedClient(context.Background())
		RecordReplacedClient(ctx, "")
		id, replaced := rec.AuthenticatedID()
		assert.True(t, replaced)
		assert.Empty(t, id)
	})
	t.Run("a context without a record and a nil record are safe", func(t *testing.T) {
		t.Parallel()
		RecordReplacedClient(context.Background(), "ignored")
		var rec *ReplacedClient
		id, replaced := rec.AuthenticatedID()
		assert.False(t, replaced)
		assert.Empty(t, id)
	})
}
