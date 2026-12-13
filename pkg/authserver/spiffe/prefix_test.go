// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package spiffeauth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHasSPIFFEPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "SPIFFE ID", in: "spiffe://example.org/ns/default/agent", want: true},
		{name: "upper case", in: "SPIFFE://example.org/agent", want: true},
		{name: "mixed case", in: "SpIfFe://example.org/agent", want: true},
		{name: "scheme only", in: "spiffe:", want: true},
		{name: "not a parseable ID", in: "spiffe:agent", want: true},
		{name: "plain client ID", in: "agent-client"},
		{name: "prefix in the middle", in: "my-spiffe://agent"},
		{name: "leading space", in: " spiffe://example.org/agent"},
		{name: "shorter than the prefix", in: "spiff"},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, HasSPIFFEPrefix(tt.in))
		})
	}
}
