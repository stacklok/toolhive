// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/idna"
)

// proxyFunc builds the Transport.Proxy function for cfg. exempt holds the
// proxy dial addresses from proxyDialAddrs. Requests that cfg routes through a
// proxy (not matched by NO_PROXY, and not to "localhost" or a loopback IP,
// which httpproxy never proxies) go to the proxy.
//
// When allowPrivate is false, this function refuses, before anything is
// dialed:
//
//   - a proxied request whose destination is an IP literal in a private,
//     loopback or link-local range, a loopback name such as "LOCALHOST" or
//     "foo.localhost", or a numeric host such as "127.1" that a resolver
//     reads as an IPv4 address. Any other destination hostname is not
//     resolved: with CONNECT the proxy resolves it, and the pod often cannot,
//     so the proxy owns the egress policy for those requests.
//   - a request that is not proxied but would dial a proxy address directly,
//     so that the guard exemption for the proxy covers only proxied requests.
//
// Transport calls this function for every request, including each redirect
// hop, so a redirect cannot get past these checks either.
func proxyFunc(
	cfg *httpproxy.Config, exempt map[string]struct{}, allowPrivate bool,
) func(*http.Request) (*url.URL, error) {
	proxyFor := cfg.ProxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		proxyURL, err := proxyFor(req.URL)
		if err != nil || allowPrivate {
			return proxyURL, err
		}
		if proxyURL == nil {
			if _, ok := exempt[proxyDialAddr(req.URL)]; ok {
				return nil, fmt.Errorf("refusing direct request to proxy address %q: %w", req.URL.Host, errPrivateIPAddress)
			}
			return nil, nil
		}
		if isPrivateDestination(req.URL.Hostname()) {
			return nil, fmt.Errorf("refusing to send request for %q through proxy %q: destination is a private address: %w",
				req.URL.Host, proxyURL.Host, errPrivateIPAddress)
		}
		return proxyURL, nil
	}
}

// proxyDialAddrs returns the host:port addresses Transport dials to reach
// the proxies named by cfg, in the form Transport passes to DialContext. Only
// these addresses are exempt from the private-IP dial guard. A proxy URL that
// does not parse is left out, so its dial stays guarded; httpproxy ignores
// such a value, so requests it would have covered dial directly.
func proxyDialAddrs(cfg *httpproxy.Config) map[string]struct{} {
	addrs := make(map[string]struct{}, 2)
	for _, raw := range []string{cfg.HTTPProxy, cfg.HTTPSProxy} {
		if u := parseProxyURL(raw); u != nil {
			addrs[proxyDialAddr(u)] = struct{}{}
		}
	}
	return addrs
}

// newGuardedDialContext returns a DialContext that refuses to connect to
// private, loopback or link-local addresses, except for the operator-configured
// proxy addresses in exempt. The exemption matches the dial address exactly, so
// it covers the hop to the proxy and nothing else. The check runs on the
// resolved peer address of every dial, as NewPrivateIPBlockingDialContext does;
// a refusal names both the requested and the resolved address.
func newGuardedDialContext(exempt map[string]struct{}) func(ctx context.Context, network, addr string) (net.Conn, error) {
	guarded := &net.Dialer{Control: protectedDialerControl}
	direct := &net.Dialer{}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, ok := exempt[addr]; ok {
			return direct.DialContext(ctx, network, addr)
		}
		conn, err := guarded.DialContext(ctx, network, addr)
		if errors.Is(err, errPrivateIPAddress) {
			// The wrapped net.OpError names the resolved address.
			return nil, fmt.Errorf("refusing direct dial to %q: %w", addr, err)
		}
		return conn, err
	}
}

// parseProxyURL parses a proxy environment value the way httpproxy does: a
// value without a scheme is read as http://.
func parseProxyURL(raw string) *url.URL {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		u, err = url.Parse("http://" + raw)
		if err != nil {
			return nil
		}
	}
	if u.Host == "" {
		return nil
	}
	return u
}

// proxyDialAddr mirrors net/http's canonicalAddr for a URL: the host in its
// IDNA ASCII form (a host that does not convert is kept as is) with the
// scheme's default port when none is given. Converting here keeps the address
// Transport passes to DialContext and the addresses in the exemption map in the
// same form, whether the proxy URL or the request URL is the Unicode one.
func proxyDialAddr(u *url.URL) string {
	host := u.Hostname()
	if ascii, err := idnaASCII(host); err == nil {
		host = ascii
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case HttpsScheme:
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// idnaASCII converts a host to its IDNA ASCII form the way net/http does: a
// host that is already ASCII is returned unchanged.
func idnaASCII(host string) (string, error) {
	if isASCII(host) {
		return host, nil
	}
	return idna.Lookup.ToASCII(host)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// isPrivateDestination reports whether a proxied request's hostname names a
// private address without needing DNS: a private, loopback or link-local IP
// literal, a loopback name, or a numeric host a resolver reads as IPv4. The
// hostname is checked in its IDNA ASCII form, which is what net/http sends the
// proxy, so a Unicode spelling such as fullwidth digits cannot hide an IP. A
// hostname that does not convert is treated as private, so it is refused.
func isPrivateDestination(hostname string) bool {
	ascii, err := idnaASCII(hostname)
	if err != nil {
		return true
	}
	host, _, _ := strings.Cut(ascii, "%")
	if addr, err := netip.ParseAddr(host); err == nil {
		return IsPrivateIP(net.IP(addr.AsSlice()))
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	return name == "localhost" || strings.HasSuffix(name, ".localhost") || IsNumericHost(host)
}
