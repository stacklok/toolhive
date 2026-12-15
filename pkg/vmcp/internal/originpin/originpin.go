// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package originpin confines the requests vMCP sends to a backend to the origin
// (scheme, host and port) of that backend's configured URL.
//
// The legacy SSE transport takes the URL it POSTs client messages to from the
// backend's first "endpoint" event, and the SDK accepts an absolute URL there.
// Those POSTs go through the chain that adds auth, identity and header-forward
// credentials, and each one is a new request, so the cross-host redirect policy
// (networking.SameHostRedirectPolicy) does not apply to them. Without a pin, a
// misbehaving or compromised backend could point vMCP's credentialed POSTs at
// any host and path vMCP can reach.
package originpin

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/stacklok/toolhive/pkg/networking"
)

// ErrCrossOrigin is returned for a request whose scheme or host:port differ from
// the backend URL's.
var ErrCrossOrigin = errors.New("refused a backend request to an origin other than the backend URL's")

// RoundTripper refuses any request whose origin differs from the backend URL's,
// before the request reaches the wrapped RoundTripper.
//
// Place it outermost in the backend chain: a refused request then never reaches
// the stages that add credentials, nor the network.
type RoundTripper struct {
	base      http.RoundTripper
	scheme    string
	hostPort  string
	backendID string
}

// NewRoundTripper wraps base with a stage that pins requests to the origin of
// baseURL. backendID names the backend in the log line written on a refusal.
// baseURL must be an absolute http or https URL.
func NewRoundTripper(base http.RoundTripper, baseURL, backendID string) (*RoundTripper, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("backend %s: invalid backend URL: %w", backendID, err)
	}
	scheme, hostPort, ok := origin(u)
	if !ok {
		return nil, fmt.Errorf("backend %s: backend URL must be an absolute http or https URL", backendID)
	}
	return &RoundTripper{base: base, scheme: scheme, hostPort: hostPort, backendID: backendID}, nil
}

// RoundTrip implements http.RoundTripper. A request to another origin is not
// sent: its body is closed, per the RoundTripper contract, and ErrCrossOrigin
// is returned.
func (t *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil {
		if scheme, hostPort, ok := origin(req.URL); ok && scheme == t.scheme && hostPort == t.hostPort {
			return t.base.RoundTrip(req)
		}
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	var host string
	if req.URL != nil {
		host = req.URL.Host
	}
	// Only the origin is logged, never the path or query, which may carry a session id.
	//nolint:gosec // G706: the refused host is logged as a structured attribute
	slog.Warn("refused a backend request to an origin other than the backend URL's",
		"backend", t.backendID, "method", req.Method, "request_host", host)
	return nil, fmt.Errorf("%w: backend %s", ErrCrossOrigin, t.backendID)
}

// CloseIdleConnections forwards to the wrapped RoundTripper so it reaches the
// concrete *http.Transport at the bottom of the chain.
func (t *RoundTripper) CloseIdleConnections() {
	networking.ForwardCloseIdle(t.base)
}

// origin returns u's lowercased scheme and its host:port, with the scheme's
// default port filled in, so http://Host and http://host:80 compare equal. ok is
// false unless u is an absolute http or https URL with a host.
func origin(u *url.URL) (scheme, hostPort string, ok bool) {
	scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", false
	}
	port := u.Port()
	switch {
	case scheme != networking.HttpScheme && scheme != networking.HttpsScheme:
		return "", "", false
	case port != "":
	case scheme == networking.HttpsScheme:
		port = "443"
	default:
		port = "80"
	}
	return scheme, net.JoinHostPort(host, port), true
}
