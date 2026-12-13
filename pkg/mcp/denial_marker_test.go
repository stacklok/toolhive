// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMarkDenied(t *testing.T) {
	t.Parallel()

	t.Run("no marker in the context is a no-op", func(t *testing.T) {
		t.Parallel()
		assert.NotPanics(t, func() { MarkDenied(context.Background(), DenialReasonPolicyDenied) })
	})

	t.Run("marks the marker with the reason", func(t *testing.T) {
		t.Parallel()
		marker := &AuthzDenialMarker{}
		MarkDenied(WithAuthzDenialMarker(context.Background(), marker), DenialReasonInvalidToken)
		assert.Equal(t, AuthzDenialMarker{Denied: true, Reason: DenialReasonInvalidToken}, *marker)
	})

	t.Run("a later mark replaces the reason", func(t *testing.T) {
		t.Parallel()
		marker := &AuthzDenialMarker{}
		ctx := WithAuthzDenialMarker(context.Background(), marker)
		MarkDenied(ctx, DenialReasonInvalidToken)
		MarkDenied(ctx, DenialReasonPolicyDenied)
		assert.Equal(t, AuthzDenialMarker{Denied: true, Reason: DenialReasonPolicyDenied}, *marker)
	})
}
