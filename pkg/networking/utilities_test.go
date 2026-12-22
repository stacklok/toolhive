// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorityMatchesAny(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		endpointURL  string
		operatorURLs []string
		want         bool
	}{
		{
			name:         "host comparison is case-insensitive",
			endpointURL:  "https://IdP.Example.COM/token",
			operatorURLs: []string{"https://idp.example.com"},
			want:         true,
		},
		{
			name:         "different path on the same authority still matches",
			endpointURL:  "https://idp.example.com/oauth2/v1/token",
			operatorURLs: []string{"https://idp.example.com/oauth2/v1/authorize"},
			want:         true,
		},
		{
			name:         "same host on a different port does not match",
			endpointURL:  "http://127.0.0.1:9999/token",
			operatorURLs: []string{"http://127.0.0.1:8080"},
			want:         false,
		},
		{
			name:         "distinct IPv6 addresses do not match",
			endpointURL:  "https://[::1]:8443/token",
			operatorURLs: []string{"https://[fd00::1]:8443"},
			want:         false,
		},
		{
			name:         "second operator entry can match",
			endpointURL:  "https://idp.example.com/token",
			operatorURLs: []string{"https://other.example.com", "https://idp.example.com"},
			want:         true,
		},
		{
			name:         "empty endpoint never matches",
			endpointURL:  "",
			operatorURLs: []string{"https://idp.example.com"},
			want:         false,
		},
		{
			name:         "no operator entries never matches",
			endpointURL:  "https://idp.example.com/token",
			operatorURLs: nil,
			want:         false,
		},
		{
			name:         "empty operator entry is not a wildcard",
			endpointURL:  "https://idp.example.com/token",
			operatorURLs: []string{""},
			want:         false,
		},
		{
			name:         "garbage operator entry is not a wildcard",
			endpointURL:  "https://idp.example.com/token",
			operatorURLs: []string{"://%%", "not a url at all"},
			want:         false,
		},
		{
			name:         "endpoint without a scheme or port is undecidable and fails closed",
			endpointURL:  "idp.example.com",
			operatorURLs: []string{"https://idp.example.com"},
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, AuthorityMatchesAny(tt.endpointURL, tt.operatorURLs...))
		})
	}
}

func TestTargetIsPrivate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "private IPv4 literal", url: "https://10.0.0.5/path", want: true},
		{name: "link-local IMDS literal", url: "http://169.254.169.254/latest", want: true},
		{name: "loopback IPv4 literal", url: "http://127.0.0.1:8080", want: true},
		{name: "localhost hostname", url: "http://localhost:9000", want: true},
		{name: "public IPv4 literal", url: "https://8.8.8.8", want: false},
		{name: "Teredo literal", url: "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]", want: false},
		{name: "unparsable", url: "://nope", want: false},
		{name: "empty host", url: "/just/a/path", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, TargetIsPrivate(context.Background(), tt.url))
		})
	}
}

// TestTargetIsPrivate_Hostname pins that a hostname counts as private only when
// every resolved address is private, so a public name cannot claim the
// private-IP exception by publishing one private record among public ones.
func TestTargetIsPrivate_Hostname(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		addrs []string
		err   error
		want  bool
	}{
		{name: "all private", addrs: []string{"10.0.0.5", "192.168.1.9"}, want: true},
		{name: "public and private mixed", addrs: []string{"93.184.216.34", "10.0.0.1"}, want: false},
		{name: "private then public", addrs: []string{"127.0.0.1", "93.184.216.34"}, want: false},
		{name: "all public", addrs: []string{"93.184.216.34"}, want: false},
		{name: "private and Teredo", addrs: []string{"10.0.0.1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"}, want: false},
		{name: "empty answer", want: false},
		{name: "resolution failure", err: errors.New("no such host"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				addrs := make([]net.IPAddr, 0, len(tt.addrs))
				for _, a := range tt.addrs {
					addrs = append(addrs, net.IPAddr{IP: net.ParseIP(a)})
				}
				return addrs, tt.err
			}
			assert.Equal(t, tt.want, targetIsPrivate(context.Background(), "https://mcp.example.com/mcp", lookup))
		})
	}
}

// TestIsInternalIP pins that the predicate used to trust a target as internal
// excludes the addresses IsPrivateIP refuses only because their embedded IPv4
// cannot be decoded, and agrees with IsPrivateIP everywhere else.
func TestIsInternalIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		ip          string
		wantPrivate bool
		want        bool
	}{
		{name: "RFC 1918", ip: "10.0.0.1", wantPrivate: true, want: true},
		{name: "loopback", ip: "::1", wantPrivate: true, want: true},
		{name: "unique local", ip: "fd00::1", wantPrivate: true, want: true},
		{name: "public IPv4", ip: "93.184.216.34", wantPrivate: false, want: false},
		{name: "NAT64 well-known embedding a private IPv4", ip: "64:ff9b::a00:1", wantPrivate: true, want: true},
		{name: "NAT64 local-use /96 embedding a private IPv4", ip: "64:ff9b:1::a00:1", wantPrivate: true, want: true},
		{name: "NAT64 local-use /96 embedding a public IPv4", ip: "64:ff9b:1::5db8:d822", wantPrivate: false, want: false},
		{name: "NAT64 local-use outside the /96", ip: "64:ff9b:1:5db8:d822::", wantPrivate: true, want: false},
		{name: "Teredo", ip: "2001:0:4136:e378:8000:63bf:3fff:fdd2", wantPrivate: true, want: false},
		{name: "6to4 embedding a private IPv4", ip: "2002:a00:1::", wantPrivate: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ip := net.ParseIP(tt.ip)
			require.NotNil(t, ip)
			assert.Equal(t, tt.wantPrivate, IsPrivateIP(ip), "IsPrivateIP")
			assert.Equal(t, tt.want, IsInternalIP(ip), "IsInternalIP")
		})
	}
}

func TestIsURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		// Valid URLs
		{
			name:     "valid https url",
			input:    "https://example.com",
			expected: true,
		},
		{
			name:     "valid http url",
			input:    "http://example.com",
			expected: true,
		},
		{
			name:     "valid https url with path",
			input:    "https://example.com/path",
			expected: true,
		},
		{
			name:     "valid https url with query params",
			input:    "https://example.com/path?param=value",
			expected: true,
		},
		{
			name:     "valid https url with fragment",
			input:    "https://example.com/path#fragment",
			expected: true,
		},
		{
			name:     "valid https url with port",
			input:    "https://example.com:8080",
			expected: true,
		},
		{
			name:     "valid https url with user info",
			input:    "https://user:pass@example.com",
			expected: true,
		},

		// Invalid URLs
		{
			name:     "empty string",
			input:    "",
			expected: false,
		},
		{
			name:     "invalid URL",
			input:    "not-a-url",
			expected: false,
		},
		{
			name:     "unsupported scheme",
			input:    "ftp://example.com",
			expected: false,
		},
		{
			name:     "missing scheme",
			input:    "example.com",
			expected: false,
		},
		{
			name:     "missing host",
			input:    "https://",
			expected: false,
		},
		{
			name:     "missing host with path",
			input:    "https:///path",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := IsURL(tt.input)
			assert.Equal(t, tt.expected, result, "Input: %s", tt.input)
		})
	}
}

func TestIsLocalhost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		// Valid localhost hosts
		{
			name:     "localhost without port",
			input:    "localhost",
			expected: true,
		},
		{
			name:     "localhost with port",
			input:    "localhost:8080",
			expected: true,
		},
		{
			name:     "localhost with large port",
			input:    "localhost:65535",
			expected: true,
		},
		{
			name:     "127.0.0.1 without port",
			input:    "127.0.0.1",
			expected: true,
		},
		{
			name:     "127.0.0.1 with port",
			input:    "127.0.0.1:8080",
			expected: true,
		},
		{
			name:     "127.0.0.1 with large port",
			input:    "127.0.0.1:65535",
			expected: true,
		},
		{
			name:     "IPv6 localhost without port",
			input:    "[::1]",
			expected: true,
		},
		{
			name:     "IPv6 localhost with port",
			input:    "[::1]:8080",
			expected: true,
		},
		{
			name:     "IPv6 localhost with large port",
			input:    "[::1]:65535",
			expected: true,
		},

		// Invalid localhost hosts
		{
			name:     "empty string",
			input:    "",
			expected: false,
		},
		{
			name:     "random hostname",
			input:    "example.com",
			expected: false,
		},
		{
			name:     "random hostname with port",
			input:    "example.com:8080",
			expected: false,
		},
		{
			name:     "public IP without port",
			input:    "8.8.8.8",
			expected: false,
		},
		{
			name:     "public IP with port",
			input:    "8.8.8.8:8080",
			expected: false,
		},
		{
			name:     "private IP without port",
			input:    "192.168.1.1",
			expected: false,
		},
		{
			name:     "private IP with port",
			input:    "192.168.1.1:8080",
			expected: false,
		},
		{
			name:     "IPv6 public address",
			input:    "[2001:db8::1]",
			expected: false,
		},
		{
			name:     "IPv6 public address with port",
			input:    "[2001:db8::1]:8080",
			expected: false,
		},
		{
			name:     "localhost with invalid port",
			input:    "localhost:99999",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "127.0.0.1 with invalid port",
			input:    "127.0.0.1:99999",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "IPv6 localhost with invalid port",
			input:    "[::1]:99999",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "localhost with non-numeric port",
			input:    "localhost:abc",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "127.0.0.1 with non-numeric port",
			input:    "127.0.0.1:abc",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "IPv6 localhost with non-numeric port",
			input:    "[::1]:abc",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "localhost with empty port",
			input:    "localhost:",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "127.0.0.1 with empty port",
			input:    "127.0.0.1:",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "IPv6 localhost with empty port",
			input:    "[::1]:",
			expected: true, // Still matches the prefix check
		},
		{
			name:     "case insensitive localhost",
			input:    "LOCALHOST",
			expected: true, // net/url lowercases hostnames anyway; case-fold is safe
		},
		{
			name:     "case insensitive localhost with port",
			input:    "LOCALHOST:8080",
			expected: true,
		},
		{
			name:     "mixed case localhost",
			input:    "LocalHost",
			expected: true,
		},
		{
			name:     "localhost with spaces",
			input:    "localhost ",
			expected: false,
		},
		{
			name:     "localhost with leading space",
			input:    " localhost",
			expected: false,
		},
		{
			name:     "127.0.0.1 with spaces",
			input:    "127.0.0.1 ",
			expected: false,
		},
		{
			name:     "127.0.0.1 with leading space",
			input:    " 127.0.0.1",
			expected: false,
		},
		{
			name:     "IPv6 localhost with spaces",
			input:    "[::1] ",
			expected: false,
		},
		{
			name:     "IPv6 localhost with leading space",
			input:    " [::1]",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := IsLocalhost(tt.input)
			assert.Equal(t, tt.expected, result, "Input: %s", tt.input)
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"CGN 100.64.0.1", "100.64.0.1", true},
		{"CGN 100.127.255.255", "100.127.255.255", true},
		{"documentation TEST-NET-1", "192.0.2.1", true},
		{"documentation TEST-NET-2", "198.51.100.1", true},
		{"documentation TEST-NET-3", "203.0.113.1", true},
		{"public IPv4", "8.8.8.8", false},
		{"public IPv6", "2001:4860:4860::8888", false},

		// IANA special-purpose ranges.
		{"IETF protocol assignments", "192.0.0.1", true},
		{"IETF protocol assignments PCP anycast", "192.0.0.9", true},
		{"6to4 relay anycast", "192.88.99.1", true},
		{"benchmarking IPv4", "198.18.0.1", true},
		{"discard-only", "100::1", true},
		{"dummy IPv6 prefix", "100:0:0:1::1", true},
		{"IETF protocol assignments IPv6 PCP anycast", "2001:1::1", true},
		{"IETF protocol assignments IPv6 benchmarking", "2001:2::1", true},
		{"IETF protocol assignments IPv6 ORCHIDv2", "2001:20::1", true},
		{"IETF protocol assignments IPv6 last address", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"just outside IETF protocol assignments IPv6", "2001:200::1", false},
		{"documentation IPv6 2001:db8::/32", "2001:db8::1", true},
		{"documentation IPv6 3fff::/20", "3fff::1", true},
		{"SRv6 SIDs", "5f00::1", true},
		{"deprecated site-local", "fec0::1", true},

		// Unspecified / "this host" / reserved ranges (defense-in-depth).
		{"unspecified IPv4", "0.0.0.0", true},
		{"unspecified IPv6", "::", true},
		{`RFC1122 "this host" 0.x`, "0.1.2.3", true},
		{"Class E reserved", "240.0.0.1", true},
		{"limited broadcast", "255.255.255.255", true},

		// NAT64 (RFC 6052 / RFC 8215): classified by the embedded IPv4.
		// IPv4-mapped form is still caught by the link-local check, not NAT64.
		{"IPv4-mapped link-local", "::ffff:169.254.169.254", true},
		// Well-known prefix 64:ff9b::/96 embedding a private/link-local IPv4.
		{"NAT64 well-known -> IMDS link-local", "64:ff9b::a9fe:a9fe", true},
		{"NAT64 well-known -> loopback", "64:ff9b::7f00:1", true},
		{"NAT64 well-known -> RFC1918 10.x", "64:ff9b::a00:1", true},
		{"NAT64 well-known -> RFC1918 192.168.x", "64:ff9b::c0a8:1", true},
		// Well-known prefix embedding a genuinely public IPv4 must stay allowed.
		{"NAT64 well-known -> public", "64:ff9b::8.8.8.8", false},
		// Local-use /96 sub-prefix is decoded the same way.
		{"NAT64 local-use /96 -> IMDS", "64:ff9b:1::a9fe:a9fe", true},
		{"NAT64 local-use /96 -> public", "64:ff9b:1::8.8.8.8", false},
		// Remainder of the local-use /48 uses a non-/96 embedding that cannot be
		// decoded, so it is blocked wholesale even when the low 32 bits look
		// public (would otherwise be a false-negative SSRF bypass).
		{"NAT64 local-use non-/96 blocked", "64:ff9b:1:1::8.8.8.8", true},

		// 6to4 (RFC 3056): classified by the embedded IPv4, decoded from bits 16-47.
		{"6to4 -> IMDS link-local", "2002:a9fe:a9fe::", true},
		{"6to4 -> RFC1918 192.168.x", "2002:c0a8:0101::", true},
		{"6to4 -> loopback", "2002:7f00:0001::", true},
		// 6to4 embedding a genuinely public IPv4 must stay allowed, proving the
		// prefix is decoded rather than blocked wholesale.
		{"6to4 -> public", "2002:0808:0808::", false},
		// Just outside the 6to4 prefix: no embedded-IPv4 decoding applies.
		{"just outside 6to4 prefix", "2003::", false},

		// Teredo (RFC 4380): the embedded client IPv4 is obfuscated via bitwise
		// NOT and cannot be decoded from the address alone, so the whole prefix
		// is blocked regardless of what the low 32 bits would decode to.
		{"Teredo simple address", "2001::1", true},
		{"Teredo address decoding to a public-looking IPv4", "2001:0:4136:e378:8000:63bf:3fff:fdf6", true},

		// IPv4-compatible (RFC 4291) and IPv4-translated (RFC 2765) addresses:
		// classified by the IPv4 in the low 32 bits.
		{"IPv4-compatible -> loopback", "::7f00:1", true},
		{"IPv4-compatible -> link-local", "::a9fe:a9fe", true},
		{"IPv4-compatible -> RFC1918 10.x", "::a00:1", true},
		{"IPv4-compatible -> public", "::8.8.8.8", false},
		{"IPv4-translated -> loopback", "::ffff:0:7f00:1", true},
		{"IPv4-translated -> link-local", "::ffff:0:a9fe:a9fe", true},
		{"IPv4-translated -> RFC1918 192.168.x", "::ffff:0:c0a8:1", true},
		{"IPv4-translated -> public", "::ffff:0:808:808", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ip := net.ParseIP(tt.ip)
			require.NotNil(t, ip, "failed to parse test IP %s", tt.ip)
			assert.Equal(t, tt.want, IsPrivateIP(ip))
		})
	}
}

func TestAddressReferencesPrivateIp(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		address string
		wantErr string // substring of the expected error; empty means allowed
	}{
		// Public IP addresses (should not error)
		{
			name:    "public IP with port",
			address: "8.8.8.8:80",
		},
		{
			name:    "public IP with different port",
			address: "1.1.1.1:443",
		},

		// Private IP addresses (should error)
		{
			name:    "localhost IP with port",
			address: "127.0.0.1:8080",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "RFC1918 10.x.x.x with port",
			address: "10.0.0.1:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "RFC1918 172.16.x.x with port",
			address: "172.16.0.1:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "RFC1918 192.168.x.x with port",
			address: "192.168.1.1:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "link-local 169.254.x.x with port",
			address: "169.254.1.1:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "IPv6 loopback with port",
			address: "[::1]:8080",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "IPv6 link-local with port",
			address: "[fe80::1]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "IPv6 unique local with port",
			address: "[fc00::1]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "NAT64 well-known to IMDS with port",
			address: "[64:ff9b::a9fe:a9fe]:443",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "NAT64 local-use to IMDS with port",
			address: "[64:ff9b:1::a9fe:a9fe]:443",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "NAT64 to public IPv4 with port",
			address: "[64:ff9b::8.8.8.8]:443",
		},
		{
			name:    "unspecified IPv4 with port",
			address: "0.0.0.0:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "unspecified IPv6 with port",
			address: "[::]:80",
			wantErr: ErrPrivateIpAddress,
		},

		// IPv6 zone suffixes must not hide a private address
		{
			name:    "zoned IPv6 link-local",
			address: "[fe80::1%eth0]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned IPv6 loopback",
			address: "[::1%lo0]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned IPv6 unique local",
			address: "[fc00::1%eth0]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned IPv4-mapped loopback",
			address: "[::ffff:127.0.0.1%1]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned IPv4-mapped IMDS",
			address: "[::ffff:169.254.169.254%eth0]:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned IPv4 loopback as passed by the dialer",
			address: "127.0.0.1%lo0:80",
			wantErr: ErrPrivateIpAddress,
		},
		{
			name:    "zoned public IPv6",
			address: "[2001:4860:4860::8888%eth0]:443",
		},

		// Invalid addresses (should error due to parsing)
		{
			name:    "hostname instead of IP literal",
			address: "example.com:443",
			wantErr: "not an IP address",
		},
		{
			name:    "invalid address format",
			address: "invalid-address",
			wantErr: "missing port in address",
		},
		{
			name:    "missing port",
			address: "8.8.8.8",
			wantErr: "missing port in address",
		},
		{
			name:    "empty address",
			address: "",
			wantErr: "missing port in address",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := AddressReferencesPrivateIp(tt.address)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestValidateEndpointURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		endpoint       string
		skipValidation bool
		expectError    bool
	}{
		// Valid HTTPS URLs (should not error)
		{
			name:        "valid HTTPS URL",
			endpoint:    "https://example.com",
			expectError: false,
		},
		{
			name:        "valid HTTPS URL with path",
			endpoint:    "https://example.com/api/v1",
			expectError: false,
		},
		{
			name:        "valid HTTPS URL with port",
			endpoint:    "https://example.com:8443",
			expectError: false,
		},

		// Localhost URLs with HTTP (should not error)
		{
			name:        "localhost HTTP URL",
			endpoint:    "http://localhost:8080",
			expectError: false,
		},
		{
			name:        "127.0.0.1 HTTP URL",
			endpoint:    "http://127.0.0.1:8080",
			expectError: false,
		},
		{
			name:        "IPv6 localhost HTTP URL",
			endpoint:    "http://[::1]:8080",
			expectError: false,
		},

		// Non-localhost HTTP URLs (should error)
		{
			name:        "HTTP URL for non-localhost",
			endpoint:    "http://example.com",
			expectError: true,
		},
		{
			name:        "HTTP URL with public IP",
			endpoint:    "http://8.8.8.8:80",
			expectError: true,
		},

		// Invalid URLs (should error)
		{
			name:        "HTTPS without a host",
			endpoint:    "https:///authorize",
			expectError: true,
		},
		{
			name:        "HTTPS with a port but no hostname",
			endpoint:    "https://:443/authorize",
			expectError: true,
		},
		{
			name:        "invalid URL format",
			endpoint:    "not-a-url",
			expectError: true,
		},
		{
			name:        "empty URL",
			endpoint:    "",
			expectError: true,
		},
		{
			name:        "unsupported scheme",
			endpoint:    "ftp://example.com",
			expectError: true,
		},
		{
			name:        "javascript URL on loopback",
			endpoint:    "javascript://localhost/",
			expectError: true,
		},
		{
			name:        "javascript URL with encoded newline on loopback",
			endpoint:    "javascript://localhost/%0aalert(1)",
			expectError: true,
		},
		{
			name:        "data URL",
			endpoint:    "data:text/html,<script>alert(1)</script>",
			expectError: true,
		},
		{
			name:        "file URL on loopback",
			endpoint:    "file://localhost/unused",
			expectError: true,
		},
		{
			name:        "file URL with an absolute path",
			endpoint:    "file://localhost/etc/passwd",
			expectError: true,
		},
		{
			name:        "non-HTTP scheme on localhost",
			endpoint:    "ftp://localhost:21",
			expectError: true,
		},

		// The development opt-out bypasses endpoint validation; structural
		// checks for these inputs live with the callers that still need them.
		{
			name:           "HTTP URL with validation skipped",
			endpoint:       "http://example.com",
			skipValidation: true,
		},
		{
			name:           "invalid URL with validation skipped",
			endpoint:       "not-a-url",
			skipValidation: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := validateEndpointURLWithSkip(tt.endpoint, tt.skipValidation)
			if tt.expectError {
				assert.Error(t, err, "Expected error for endpoint: %s", tt.endpoint)
			} else {
				assert.NoError(t, err, "Expected no error for endpoint: %s", tt.endpoint)
			}
		})
	}
}

func TestValidateHTTPSURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		url         string
		expectError bool
	}{
		{
			name:        "valid HTTPS URL",
			url:         "https://llm.example.com",
			expectError: false,
		},
		{
			name:        "valid HTTPS URL with path",
			url:         "https://llm.example.com/api/v1",
			expectError: false,
		},
		{
			name:        "valid HTTPS URL with port",
			url:         "https://llm.example.com:8443",
			expectError: false,
		},
		{
			name:        "HTTP rejected even for localhost",
			url:         "http://localhost:8080",
			expectError: true,
		},
		{
			name:        "HTTP rejected for remote host",
			url:         "http://llm.example.com",
			expectError: true,
		},
		{
			name:        "missing host",
			url:         "https://",
			expectError: true,
		},
		{
			name:        "unsupported scheme",
			url:         "ftp://llm.example.com",
			expectError: true,
		},
		{
			name:        "invalid URL format",
			url:         "not-a-url",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateHTTPSURL(tt.url)
			if tt.expectError {
				assert.Error(t, err, "Expected error for URL: %s", tt.url)
			} else {
				assert.NoError(t, err, "Expected no error for URL: %s", tt.url)
			}
		})
	}
}

func TestValidateIssuerURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		url         string
		expectError bool
	}{
		{
			name:        "valid HTTPS issuer",
			url:         "https://auth.example.com",
			expectError: false,
		},
		{
			name:        "valid HTTPS issuer with path",
			url:         "https://auth.example.com/realms/myrealm",
			expectError: false,
		},
		{
			name:        "localhost HTTP allowed for development",
			url:         "http://localhost:8080",
			expectError: false,
		},
		{
			name:        "127.0.0.1 HTTP allowed for development",
			url:         "http://127.0.0.1:9000",
			expectError: false,
		},
		{
			name:        "HTTP rejected for remote host",
			url:         "http://auth.example.com",
			expectError: true,
		},
		{
			name:        "missing host",
			url:         "https://",
			expectError: true,
		},
		{
			name:        "invalid URL format",
			url:         "not-a-url",
			expectError: true,
		},
		{
			name:        "unsupported scheme",
			url:         "ftp://auth.example.com",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateIssuerURL(tt.url)
			if tt.expectError {
				assert.Error(t, err, "Expected error for URL: %s", tt.url)
			} else {
				assert.NoError(t, err, "Expected no error for URL: %s", tt.url)
			}
		})
	}
}

func TestValidateLoopbackAddress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		addr    string
		wantErr bool
	}{
		{"127.0.0.1:14000", false},
		{"[::1]:14000", false},
		{"0.0.0.0:14000", true},
		{"192.168.1.1:14000", true},
		{"10.0.0.1:14000", true},
		{"notanaddr", true},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			t.Parallel()
			err := ValidateLoopbackAddress(tt.addr)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestIsNumericHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		host string
		want bool
	}{
		{"2130706433", true},
		{"0x7f.1", true},
		{"0x7f000001", true},
		{"0X7F.0.0.1", true},
		{"127.1", true},
		{"0177.0.0.1", true},
		{"10.1", true},
		{"127.1.", true},
		{"127.0.0.1", false}, // a canonical IP, handled by net.ParseIP
		{"::1", false},
		{"ghcr.io", false},
		{"registry-1.docker.io", false},
		{"1password.com", false},
		{"123.example", false},
		{"localhost", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsNumericHost(tt.host))
		})
	}
}

func TestIsLoopbackHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		host string
		want bool
	}{
		{host: "localhost", want: true},
		{host: "LocalHost:8080", want: true},
		{host: "127.0.0.1", want: true},
		{host: "127.0.0.1:8080", want: true},
		{host: "127.255.0.9:1", want: true},
		{host: "::1", want: true},
		{host: "[::1]", want: true},
		{host: "[::1]:8080", want: true},
		{host: "[0:0::1]:8080", want: true},

		// IPv4-mapped IPv6 forms of 127.0.0.1 are not loopback hosts.
		{host: "::ffff:127.0.0.1", want: false},
		{host: "[::ffff:127.0.0.1]:8080", want: false},
		{host: "[::ffff:7f00:1]", want: false},
		// Zoned literals are not accepted either.
		{host: "[::1%25lo0]:8080", want: false},
		{host: "::1%lo0", want: false},

		{host: "", want: false},
		{host: "0.0.0.0:8080", want: false},
		{host: "[::]:8080", want: false},
		{host: "192.168.1.10:8080", want: false},
		{host: "[fd00::1]:8080", want: false},
		{host: "localhost.example.com", want: false},
		{host: "127.0.0.1.example.com", want: false},
		{host: "127.1", want: false},
		{host: "0x7f000001", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, IsLoopbackHost(tc.host))
		})
	}
}
