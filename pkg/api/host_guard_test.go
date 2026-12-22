// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHostGuard(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		bindHost       string
		allowedOrigins []string
		host           string
		want           int
	}{
		// Names and loopback literals accepted on every bind.
		{name: "localhost", bindHost: "0.0.0.0", host: "localhost:8080", want: http.StatusOK},
		{name: "localhost with trailing dot", bindHost: "0.0.0.0", host: "localhost.:8080", want: http.StatusOK},
		{name: "IPv4 loopback", bindHost: "0.0.0.0", host: "127.0.0.1:8080", want: http.StatusOK},
		{name: "other 127/8 address", bindHost: "0.0.0.0", host: "127.0.0.2:8080", want: http.StatusOK},
		{name: "IPv6 loopback", bindHost: "0.0.0.0", host: "[::1]:8080", want: http.StatusOK},
		{name: "IPv6 loopback without port", bindHost: "0.0.0.0", host: "[::1]", want: http.StatusOK},
		{name: "no Host header", bindHost: "0.0.0.0", host: "", want: http.StatusOK},

		// IP literals that are not loopback.
		{name: "LAN IPv4", bindHost: "0.0.0.0", host: "192.168.1.10:8080", want: http.StatusForbidden},
		{name: "public IPv4", bindHost: "0.0.0.0", host: "203.0.113.7", want: http.StatusForbidden},
		{name: "ULA IPv6", bindHost: "::", host: "[fd00::1]:8080", want: http.StatusForbidden},
		{name: "IPv4-mapped loopback", bindHost: "0.0.0.0", host: "[::ffff:127.0.0.1]:8080", want: http.StatusForbidden},
		{name: "IPv4-mapped loopback hex", bindHost: "0.0.0.0", host: "[::ffff:7f00:1]:8080", want: http.StatusForbidden},
		{name: "zoned IPv6 loopback", bindHost: "0.0.0.0", host: "[::1%25lo0]:8080", want: http.StatusForbidden},
		{name: "loopback-looking name", bindHost: "0.0.0.0", host: "127.0.0.1.example.com:8080", want: http.StatusForbidden},
		{name: "other name", bindHost: "127.0.0.1", host: "example.com:8080", want: http.StatusForbidden},

		// Unspecified addresses: admitted only when they are the --host value.
		{name: "IPv4 unspecified on loopback bind", bindHost: "127.0.0.1", host: "0.0.0.0:8080", want: http.StatusForbidden},
		{name: "IPv6 unspecified on loopback bind", bindHost: "127.0.0.1", host: "[::]:8080", want: http.StatusForbidden},
		{name: "IPv4 unspecified bind", bindHost: "0.0.0.0", host: "0.0.0.0:8080", want: http.StatusOK},
		{name: "IPv6 unspecified on IPv4 unspecified bind", bindHost: "0.0.0.0", host: "[::]:8080", want: http.StatusForbidden},
		{name: "IPv6 unspecified bind in another spelling", bindHost: "::", host: "[0:0::0]:8080", want: http.StatusOK},
		{name: "IPv4 unspecified on IPv6 unspecified bind", bindHost: "::", host: "0.0.0.0:8080", want: http.StatusForbidden},

		// Admitted through --host or --allowed-origins.
		{name: "bind address", bindHost: "192.168.1.10", host: "192.168.1.10:8080", want: http.StatusOK},
		{name: "bind address, other LAN IP", bindHost: "192.168.1.10", host: "192.168.1.11:8080", want: http.StatusForbidden},
		{name: "IPv6 bind address in another spelling", bindHost: "fd00::1", host: "[FD00:0::1]:8080", want: http.StatusOK},
		{name: "zoned IPv6 bind address", bindHost: "fe80::1%eth0", host: "[fe80::1]:8080", want: http.StatusOK},
		{name: "zoned IPv6 bind address, zoned Host", bindHost: "fe80::1%eth0", host: "[fe80::1%25eth0]:8080", want: http.StatusForbidden},
		{name: "IPv4-mapped bind address", bindHost: "::ffff:192.168.1.10", host: "192.168.1.10:8080", want: http.StatusOK},
		{name: "IPv4-mapped bind address, mapped Host", bindHost: "192.168.1.10", host: "[::ffff:192.168.1.10]:8080", want: http.StatusForbidden},
		{name: "bind name", bindHost: "thv.lan", host: "THV.lan:8080", want: http.StatusOK},
		{
			name: "allowed origin IP", bindHost: "0.0.0.0", allowedOrigins: []string{"http://192.168.1.10:8080"},
			host: "192.168.1.10:8080", want: http.StatusOK,
		},
		{
			name: "allowed origin name", bindHost: "0.0.0.0", allowedOrigins: []string{"https://thv.example.com"},
			host: "thv.example.com", want: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			handler := hostGuard(tc.bindHost, tc.allowedOrigins)(next)

			req := httptest.NewRequest(http.MethodGet, "/api/v1beta/version", nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code)
		})
	}
}
