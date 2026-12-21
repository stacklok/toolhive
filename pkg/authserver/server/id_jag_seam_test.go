// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/url"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

func TestOwnsResourceParameter(t *testing.T) {
	t.Parallel()

	exchange := oauth2.Arguments{oauthproto.GrantTypeTokenExchange}
	requestedIDJAG := url.Values{"requested_token_type": {oauthproto.TokenTypeIDJAG}}

	tests := []struct {
		name   string
		grants oauth2.Arguments
		form   url.Values
		want   bool
	}{
		{name: "token exchange asking for an ID-JAG", grants: exchange, form: requestedIDJAG, want: true},
		{
			name:   "grant_type with two values",
			grants: oauth2.Arguments{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeRefreshToken},
			form:   requestedIDJAG,
		},
		{name: "other grant type", grants: oauth2.Arguments{oauthproto.GrantTypeAuthorizationCode}, form: requestedIDJAG},
		{name: "requested_token_type absent", grants: exchange, form: url.Values{}},
		{
			name:   "requested_token_type access token",
			grants: exchange,
			form:   url.Values{"requested_token_type": {oauthproto.TokenTypeAccessToken}},
		},
		{
			// url.Values.Get returns the first value, so a repeated parameter is read as its
			// first value. A misread is safe: the token endpoint refuses any response that
			// is not an ID-JAG or that carries a granted audience.
			name:   "repeated requested_token_type, ID-JAG first",
			grants: exchange,
			form:   url.Values{"requested_token_type": {oauthproto.TokenTypeIDJAG, oauthproto.TokenTypeAccessToken}},
			want:   true,
		},
		{
			name:   "repeated requested_token_type, ID-JAG second",
			grants: exchange,
			form:   url.Values{"requested_token_type": {oauthproto.TokenTypeAccessToken, oauthproto.TokenTypeIDJAG}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			requester := &oauth2.AccessRequest{GrantTypes: tt.grants, Request: oauth2.Request{Form: tt.form}}
			assert.Equal(t, tt.want, OwnsResourceParameter(requester))
		})
	}
}

func TestIsRefreshTokenExchange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		form url.Values
		want bool
	}{
		{name: "refresh token requested", form: url.Values{"requested_token_type": {oauthproto.TokenTypeRefreshToken}}, want: true},
		{name: "refresh token subject", form: url.Values{"subject_token_type": {oauthproto.TokenTypeRefreshToken}}, want: true},
		{
			name: "ID-JAG from a refresh token subject",
			form: url.Values{
				"subject_token_type":   {oauthproto.TokenTypeRefreshToken},
				"requested_token_type": {oauthproto.TokenTypeIDJAG},
			},
			want: true,
		},
		{
			name: "ID-JAG from an access token subject",
			form: url.Values{
				"subject_token_type":   {oauthproto.TokenTypeAccessToken},
				"requested_token_type": {oauthproto.TokenTypeIDJAG},
			},
		},
		{name: "plain exchange", form: url.Values{"subject_token_type": {oauthproto.TokenTypeAccessToken}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsRefreshTokenExchange(tt.form))
		})
	}
}
