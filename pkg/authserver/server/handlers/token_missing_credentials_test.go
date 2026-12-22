// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTokenRequest(t *testing.T, form url.Values, mutate func(*http.Request)) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if mutate != nil {
		mutate(req)
	}
	require.NoError(t, req.ParseForm())
	return req
}

func TestNormalizeMissingCredentialsError(t *testing.T) {
	t.Parallel()

	customRefusal := &oauth2.RFC6749Error{
		ErrorField:       oauth2.ErrInvalidClient.ErrorField,
		DescriptionField: "client_authentication_required",
		CodeField:        http.StatusUnauthorized,
	}

	tests := []struct {
		name       string
		form       url.Values
		mutate     func(*http.Request)
		err        error
		wantStatus int
	}{
		{
			name:       "no credentials becomes 400",
			form:       url.Values{"grant_type": {"authorization_code"}},
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "empty credential fields count as absent",
			form:       url.Values{"client_id": {""}, "client_secret": {""}},
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "authorization header keeps 401",
			form:       url.Values{"grant_type": {"authorization_code"}},
			mutate:     func(r *http.Request) { r.SetBasicAuth("client", "wrong") },
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "form client_id keeps 401",
			form:       url.Values{"client_id": {"unknown"}},
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "form client_secret keeps 401",
			form:       url.Values{"client_secret": {"wrong"}},
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "client assertion keeps 401",
			form:       url.Values{"client_assertion": {"x.y.z"}},
			err:        oauth2.ErrInvalidClient,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "handler-authored refusal is untouched",
			form:       url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}},
			err:        customRefusal,
			wantStatus: http.StatusUnauthorized,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := newTokenRequest(t, tt.form, tt.mutate)
			got := normalizeMissingCredentialsError(req, tt.err)

			rfcErr, ok := oauth2.AsRFC6749Error(got)
			require.True(t, ok)
			assert.Equal(t, tt.wantStatus, rfcErr.CodeField)
			assert.Equal(t, oauth2.ErrInvalidClient.ErrorField, rfcErr.ErrorField)
		})
	}

	t.Run("provider error value is not mutated", func(t *testing.T) {
		t.Parallel()

		req := newTokenRequest(t, url.Values{"grant_type": {"authorization_code"}}, nil)
		_ = normalizeMissingCredentialsError(req, oauth2.ErrInvalidClient)
		assert.Equal(t, http.StatusUnauthorized, oauth2.ErrInvalidClient.CodeField)
	})

	t.Run("other errors pass through", func(t *testing.T) {
		t.Parallel()

		req := newTokenRequest(t, url.Values{}, nil)
		other := errors.New("boom")
		assert.Same(t, other, normalizeMissingCredentialsError(req, other))
		assert.Equal(t, oauth2.ErrInvalidGrant, normalizeMissingCredentialsError(req, oauth2.ErrInvalidGrant))
	})
}
