// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/oci"
)

func TestIsAmbiguousCatalogCandidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{name: "org/name without tag is ambiguous", raw: "myorg/my-skill", want: true},
		{name: "reverse-dns namespace/name without tag is ambiguous", raw: "io.github.stacklok/my-skill", want: true},
		{name: "name:tag is not ambiguous", raw: "my-skill:v1.0.0", want: false},
		{name: "org/name:tag is not ambiguous", raw: "myorg/my-skill:v1.0.0", want: false},
		{name: "multi-segment registry ref without tag is not ambiguous", raw: "ghcr.io/org/my-skill", want: false},
		{name: "registry ref with tag is not ambiguous", raw: "ghcr.io/org/my-skill:v1.0.0", want: false},
		{
			name: "digest ref is not ambiguous",
			raw:  "ghcr.io/my-skill@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, err := oci.ParseRef(tt.raw)
			require.NoError(t, err)
			assert.Equal(t, tt.want, isAmbiguousCatalogCandidate(ref))
		})
	}
}
