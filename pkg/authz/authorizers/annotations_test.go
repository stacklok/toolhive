// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authorizers

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func boolPtr(b bool) *bool { return &b }

func TestToolAnnotationsContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		annotations *ToolAnnotations
		wantNil     bool
	}{
		{
			name: "round-trip with all fields",
			annotations: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
		},
		{
			name: "round-trip with partial fields",
			annotations: &ToolAnnotations{
				ReadOnlyHint: boolPtr(true),
			},
		},
		{
			name:        "nil annotations stored returns nil",
			annotations: nil,
			wantNil:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := WithToolAnnotations(t.Context(), tc.annotations)
			got := ToolAnnotationsFromContext(ctx)

			if tc.wantNil {
				assert.Nil(t, got)
			} else {
				require.NotNil(t, got)
				assert.Equal(t, tc.annotations, got)
			}
		})
	}
}

func TestToolAnnotationsFromContext_Empty(t *testing.T) {
	t.Parallel()

	// Context that never had annotations stored should return nil.
	got := ToolAnnotationsFromContext(t.Context())
	assert.Nil(t, got)
}

func TestAnnotationsToMap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		annotations *ToolAnnotations
		want        map[string]interface{}
	}{
		{
			name:        "nil input returns nil",
			annotations: nil,
			want:        nil,
		},
		{
			name:        "empty struct returns empty map",
			annotations: &ToolAnnotations{},
			want:        map[string]interface{}{},
		},
		{
			name: "all fields set",
			annotations: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
			want: map[string]interface{}{
				"readOnlyHint":    true,
				"destructiveHint": false,
				"idempotentHint":  true,
				"openWorldHint":   false,
			},
		},
		{
			name: "partial fields only includes non-nil",
			annotations: &ToolAnnotations{
				ReadOnlyHint:   boolPtr(true),
				IdempotentHint: boolPtr(false),
			},
			want: map[string]interface{}{
				"readOnlyHint":   true,
				"idempotentHint": false,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := AnnotationsToMap(tc.annotations)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestWithMCPDefaults(t *testing.T) {
	t.Parallel()

	defaults := &ToolAnnotations{
		ReadOnlyHint:    boolPtr(false),
		DestructiveHint: boolPtr(true),
		IdempotentHint:  boolPtr(false),
		OpenWorldHint:   boolPtr(true),
	}

	tests := []struct {
		name string
		in   *ToolAnnotations
		want *ToolAnnotations
	}{
		{
			name: "nil gives all four defaults",
			in:   nil,
			want: defaults,
		},
		{
			name: "no hints gives all four defaults",
			in:   &ToolAnnotations{},
			want: defaults,
		},
		{
			name: "declared hints are kept and the rest take defaults",
			in:   &ToolAnnotations{IdempotentHint: boolPtr(true), OpenWorldHint: boolPtr(false)},
			want: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
		},
		{
			name: "readOnlyHint true alone makes destructiveHint false",
			in:   &ToolAnnotations{ReadOnlyHint: boolPtr(true)},
			want: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			name: "readOnlyHint true keeps an explicit destructiveHint true",
			in:   &ToolAnnotations{ReadOnlyHint: boolPtr(true), DestructiveHint: boolPtr(true)},
			want: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			name: "readOnlyHint false alone keeps destructiveHint true",
			in:   &ToolAnnotations{ReadOnlyHint: boolPtr(false)},
			want: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
		},
		{
			name: "values opposite to the defaults are kept",
			in: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
			want: &ToolAnnotations{
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(false),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// A value snapshot, so a write through a shared pointer would show.
			before := AnnotationsToMap(tc.in)

			got := WithMCPDefaults(tc.in)
			assert.Equal(t, tc.want, got)

			// The result shares no pointers with the input or with another result.
			again := WithMCPDefaults(tc.in)
			for _, p := range hintPointers(got) {
				assert.False(t, slices.Contains(hintPointers(again), p), "shared with another result")
				assert.False(t, slices.Contains(hintPointers(tc.in), p), "shared with the input")
			}

			// Changing the result leaves the input and later results alone.
			*got.DestructiveHint = !*got.DestructiveHint
			assert.Equal(t, before, AnnotationsToMap(tc.in), "the input must not be modified")
			assert.Equal(t, tc.want, WithMCPDefaults(tc.in))
		})
	}
}

// hintPointers returns the non-nil hint pointers of a. slices.Contains compares
// them by address, not by the value they point to.
func hintPointers(a *ToolAnnotations) []*bool {
	if a == nil {
		return nil
	}
	var out []*bool
	for _, p := range []*bool{a.ReadOnlyHint, a.DestructiveHint, a.IdempotentHint, a.OpenWorldHint} {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}
