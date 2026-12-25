// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstreamtoken

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
)

func TestIsTransientRefreshFailure(t *testing.T) {
	t.Parallel()

	refreshFailed := func(cause error) error {
		return fmt.Errorf("%w: %w", ErrRefreshFailed, cause)
	}
	tokenEndpoint := func(status int, code string) error {
		return refreshFailed(&oauth2.RetrieveError{Response: &http.Response{StatusCode: status}, ErrorCode: code})
	}
	dialFailed := &url.Error{
		Op:  "Post",
		URL: "https://idp.example/token",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "token endpoint 5xx", err: tokenEndpoint(http.StatusServiceUnavailable, ""), want: true},
		{name: "timeout", err: refreshFailed(context.DeadlineExceeded), want: true},
		{name: "cancelled", err: refreshFailed(context.Canceled), want: true},
		{name: "network error", err: refreshFailed(dialFailed), want: true},
		{name: "provider not available yet", err: refreshFailed(upstream.ErrUpstreamUnavailable), want: true},
		{name: "another OAuth error code", err: tokenEndpoint(http.StatusUnauthorized, "invalid_client")},
		{name: "refreshed ID token names another subject", err: refreshFailed(upstream.ErrSubjectMismatch)},
		{
			name: "row deleted after a storage timeout",
			err:  refreshFailed(fmt.Errorf("row deleted: %w: %w", storage.ErrNotFound, context.DeadlineExceeded)),
		},
		{name: "refresh failure with no cause", err: ErrRefreshFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, IsTransientRefreshFailure(tt.err))
		})
	}
}
