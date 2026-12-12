// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package originpin

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type closeSpy struct {
	io.Reader
	closed bool
}

func (c *closeSpy) Close() error {
	c.closed = true
	return nil
}

func TestRoundTripper(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		baseURL    string
		requestURL string
		allowed    bool
	}{
		{"same origin, other path", "http://backend:8080/sse", "http://backend:8080/messages?sessionid=1", true},
		{"default http port made explicit", "http://backend/sse", "http://backend:80/messages", true},
		{"default https port left out", "https://backend:443/sse", "https://backend/messages", true},
		{"case-insensitive scheme and host", "http://Backend.Example/sse", "HTTP://backend.example/messages", true},
		{"IPv6 literal", "http://[::1]:9000/sse", "http://[::1]:9000/messages", true},
		{"other host", "http://backend:8080/sse", "http://attacker:8080/messages", false},
		{"other port on the same host", "http://backend:8080/sse", "http://backend:9090/messages", false},
		{"https downgraded to http", "https://backend/sse", "http://backend:443/messages", false},
		{"http upgraded to https", "http://backend:8080/sse", "https://backend:8080/messages", false},
		{"cloud metadata address", "http://backend:8080/sse", "http://169.254.169.254/latest/meta-data", false},
		{"userinfo does not change the host", "http://backend:8080/sse", "http://backend:8080@attacker:8080/messages", false},
		{"non-http scheme", "http://backend:8080/sse", "file://backend:8080/etc/passwd", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var reached bool
			base := roundTripperFunc(func(*http.Request) (*http.Response, error) {
				reached = true
				return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
			})
			rt, err := NewRoundTripper(base, tc.baseURL, "backend-a")
			require.NoError(t, err)

			body := &closeSpy{Reader: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)}
			req, err := http.NewRequest(http.MethodPost, tc.requestURL, body)
			require.NoError(t, err)

			resp, err := rt.RoundTrip(req)
			if tc.allowed {
				require.NoError(t, err)
				assert.Equal(t, http.StatusAccepted, resp.StatusCode)
				assert.True(t, reached, "a same-origin request must reach the wrapped RoundTripper")
				return
			}
			require.ErrorIs(t, err, ErrCrossOrigin)
			assert.Contains(t, err.Error(), "backend-a")
			assert.Nil(t, resp)
			assert.False(t, reached, "a cross-origin request must not reach the wrapped RoundTripper")
			assert.True(t, body.closed, "the refused request's body must be closed")
		})
	}
}

func TestNewRoundTripperRejectsUnusableBaseURL(t *testing.T) {
	t.Parallel()

	for _, baseURL := range []string{"", "/relative/sse", "backend:8080", "ftp://backend/sse", "http://%zz"} {
		_, err := NewRoundTripper(http.DefaultTransport, baseURL, "backend-a")
		assert.Error(t, err, "base URL %q", baseURL)
	}
}

type idleSpy struct {
	http.RoundTripper
	closed int
}

func (s *idleSpy) CloseIdleConnections() { s.closed++ }

func TestRoundTripperForwardsCloseIdleConnections(t *testing.T) {
	t.Parallel()

	spy := &idleSpy{}
	rt, err := NewRoundTripper(spy, "http://backend/sse", "backend-a")
	require.NoError(t, err)
	rt.CloseIdleConnections()
	assert.Equal(t, 1, spy.closed)
}
