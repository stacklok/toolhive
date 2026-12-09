// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsAuthorizationGrantJWT(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		typ  string
		want bool
	}{
		{name: "ID-JAG exact", typ: JWTTypeIDJAG, want: true},
		{name: "ID-JAG with application prefix", typ: "application/oauth-id-jag+jwt", want: true},
		{name: "ID-JAG mixed case", typ: "Application/OAuth-ID-JAG+JWT", want: true},
		{name: "WAG exact", typ: JWTTypeWAG, want: true},
		{name: "WAG with application prefix", typ: "application/oauth-wag+jwt", want: true},
		{name: "WAG upper case", typ: "OAUTH-WAG+JWT", want: true},
		{name: "WAG mixed case with prefix", typ: "Application/OAuth-WAG+Jwt", want: true},
		{name: "WAG trailing suffix", typ: "oauth-wag+jwtx", want: false},
		{name: "WAG other top-level type", typ: "text/oauth-wag+jwt", want: false},
		{name: "WAG without +jwt", typ: "oauth-wag", want: false},
		{name: "WAG without oauth-", typ: "wag+jwt", want: false},
		{name: "application/jwt", typ: "application/jwt", want: false},
		{name: "plain JWT", typ: "JWT", want: false},
		{name: "at+jwt", typ: "at+jwt", want: false},
		{name: "empty", typ: "", want: false},
		{name: "only the prefix", typ: "application/", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsAuthorizationGrantJWT(tt.typ))
		})
	}
}

func TestIsJOSEType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		headerTyp string
		mediaType string
		want      bool
	}{
		{name: "bare match", headerTyp: "oauth-id-jag+jwt", mediaType: JWTTypeIDJAG, want: true},
		{name: "header with application prefix", headerTyp: "application/oauth-id-jag+jwt", mediaType: JWTTypeIDJAG, want: true},
		{name: "media type with application prefix", headerTyp: "oauth-id-jag+jwt", mediaType: "application/oauth-id-jag+jwt", want: true},
		{name: "prefix on both", headerTyp: "application/oauth-id-jag+jwt", mediaType: "application/oauth-id-jag+jwt", want: true},
		{name: "upper case", headerTyp: "OAUTH-ID-JAG+JWT", mediaType: JWTTypeIDJAG, want: true},
		{name: "mixed case with prefix", headerTyp: "Application/OAuth-ID-JAG+Jwt", mediaType: JWTTypeIDJAG, want: true},
		{name: "plain JWT", headerTyp: "JWT", mediaType: JWTTypeIDJAG, want: false},
		{name: "at+jwt", headerTyp: "at+jwt", mediaType: JWTTypeIDJAG, want: false},
		{name: "application/at+jwt", headerTyp: "application/at+jwt", mediaType: JWTTypeIDJAG, want: false},
		{name: "trailing suffix", headerTyp: "oauth-id-jag+jwtx", mediaType: JWTTypeIDJAG, want: false},
		{name: "leading prefix text", headerTyp: "xoauth-id-jag+jwt", mediaType: JWTTypeIDJAG, want: false},
		{name: "other top-level type", headerTyp: "text/oauth-id-jag+jwt", mediaType: JWTTypeIDJAG, want: false},
		{name: "empty header", headerTyp: "", mediaType: JWTTypeIDJAG, want: false},
		{name: "header is only the prefix", headerTyp: "application/", mediaType: JWTTypeIDJAG, want: false},
		{name: "both empty", headerTyp: "", mediaType: "", want: false},
		{name: "empty media type", headerTyp: "JWT", mediaType: "", want: false},
		{name: "both only the prefix", headerTyp: "application/", mediaType: "application/", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsJOSEType(tt.headerTyp, tt.mediaType))
		})
	}
}
