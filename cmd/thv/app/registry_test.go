// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTruncateString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "multi-byte text at the limit is unchanged", in: strings.Repeat("é", 25), want: strings.Repeat("é", 25)},
		{name: "ASCII is cut at the limit", in: strings.Repeat("a", 51), want: strings.Repeat("a", 47) + "..."},
		{name: "rune ending at the cut is kept", in: strings.Repeat("a", 45) + "é abc", want: strings.Repeat("a", 45) + "é..."},
		{name: "2-byte rune split by the cut is dropped", in: strings.Repeat("a", 46) + "é abc", want: strings.Repeat("a", 46) + "..."},
		{name: "4-byte rune split by the cut is dropped", in: strings.Repeat("a", 44) + "🚀 abc", want: strings.Repeat("a", 44) + "..."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, truncateString(tt.in, 50))
		})
	}
}
