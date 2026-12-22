// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestJWSHeaderTooLong(t *testing.T) {
	t.Parallel()

	header := func(n int) string { return strings.Repeat("h", n) }
	tests := []struct {
		name  string
		token string
		want  bool
	}{
		{name: "short header", token: "eyJhbGciOiJSUzI1NiJ9.e30.c2ln", want: false},
		{name: "header at the limit", token: header(MaxJWSHeaderLength) + ".e30.c2ln", want: false},
		{name: "header one over the limit", token: header(MaxJWSHeaderLength+1) + ".e30.c2ln", want: true},
		{name: "long payload does not count", token: "e30." + header(1<<20) + ".c2ln", want: false},
		{name: "no separator counts the whole input", token: header(MaxJWSHeaderLength + 1), want: true},
		{name: "empty", token: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, JWSHeaderTooLong(tt.token))
		})
	}
}
