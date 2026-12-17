// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http/httpproxy"
)

// forwardProxy is a minimal HTTP forward proxy on a loopback address. It
// answers absolute-form requests itself (redirecting a request for /redirect
// to the URL in its "to" query parameter) and tunnels CONNECT requests to
// tunnelTo, whatever host the client named, standing in for the proxy's own
// DNS resolution.
type forwardProxy struct {
	*httptest.Server
	hits     atomic.Int32
	tunnelTo string
}

func newForwardProxy(t *testing.T, tunnelTo string) *forwardProxy {
	t.Helper()
	p := &forwardProxy{tunnelTo: tunnelTo}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		if r.Method != http.MethodConnect {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, "proxied "+r.URL.String())
			return
		}
		upstream, err := net.Dial("tcp", p.tunnelTo)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = upstream.Close()
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		client, buf, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, buf)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}))
	t.Cleanup(p.Close)
	return p
}

// buildWithProxyEnv builds b with the proxy environment set to cfg. It uses
// t.Setenv, so callers cannot run in parallel.
func buildWithProxyEnv(t *testing.T, b *HttpClientBuilder, cfg *httpproxy.Config) *http.Client {
	t.Helper()
	for name, value := range map[string]string{
		"HTTP_PROXY": cfg.HTTPProxy, "HTTPS_PROXY": cfg.HTTPSProxy, "NO_PROXY": cfg.NoProxy,
	} {
		// Set both spellings: httpproxy prefers the lowercase one but falls
		// back to the uppercase one, so a lowercase variable the runner has
		// set must not leak into the test.
		t.Setenv(name, value)
		t.Setenv(strings.ToLower(name), value)
	}
	// httpproxy ignores HTTP_PROXY when this CGI variable is set.
	t.Setenv("REQUEST_METHOD", "")
	client, err := b.Build()
	require.NoError(t, err)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func get(t *testing.T, client *http.Client, rawURL string) (string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(body), nil
}

//nolint:paralleltest // sets the proxy environment
func TestBuild_ProxyIsOptIn(t *testing.T) {
	proxy := newForwardProxy(t, "")
	cfg := &httpproxy.Config{HTTPProxy: proxy.URL, HTTPSProxy: proxy.URL}

	client := buildWithProxyEnv(t, NewHttpClientBuilder().WithInsecureAllowHTTP(true), cfg)
	transport := client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
	assert.Nil(t, transport.Proxy, "a client that did not opt in must ignore proxy settings")

	client = buildWithProxyEnv(t,
		NewHttpClientBuilder().WithInsecureAllowHTTP(true).WithProxyFromEnvironment(true), cfg)
	transport = client.Transport.(*ValidatingTransport).Transport.(*http.Transport)
	require.NotNil(t, transport.Proxy)
}

//nolint:paralleltest // sets the proxy environment
func TestBuild_ProxyFromEnvironment(t *testing.T) {
	tests := []struct {
		name         string
		allowPrivate bool
		noProxy      string
		url          string
		wantBody     string
		wantErr      string
		wantHits     int32
	}{
		{
			// The proxy listens on loopback, so this also shows the proxy
			// hop is exempt from the private-IP guard.
			name:     "hostname destination goes through a private proxy",
			url:      "http://upstream.example/path",
			wantBody: "proxied http://upstream.example/path",
			wantHits: 1,
		},
		{
			name:    "private IP literal destination is refused before the proxy",
			url:     "http://10.1.2.3/path",
			wantErr: "destination is a private address",
		},
		{
			name:    "IPv4-mapped IPv6 literal destination is refused before the proxy",
			url:     "http://[::ffff:10.1.2.3]/path",
			wantErr: "destination is a private address",
		},
		{
			// httpproxy only keeps the exact string "localhost" off the proxy.
			name:    "loopback name destination is refused before the proxy",
			url:     "http://LOCALHOST/path",
			wantErr: "destination is a private address",
		},
		{
			name:    "numeric host destination is refused before the proxy",
			url:     "http://2130706433/path",
			wantErr: "destination is a private address",
		},
		{
			// net/http maps this to 169.254.169.254 before it reaches the proxy.
			name:    "fullwidth-digit IP literal destination is refused before the proxy",
			url:     "http://１６９.２５４.１６９.２５４/path",
			wantErr: "destination is a private address",
		},
		{
			name:    "ideographic-dot IP literal destination is refused before the proxy",
			url:     "http://１０。０。０。１/path",
			wantErr: "destination is a private address",
		},
		{
			name:    "fullwidth numeric host destination is refused before the proxy",
			url:     "http://１２７.１/path",
			wantErr: "destination is a private address",
		},
		{
			name:     "redirect to a private IP literal is refused at the next hop",
			url:      "http://upstream.example/redirect?to=http://10.1.2.3/",
			wantErr:  "destination is a private address",
			wantHits: 1,
		},
		{
			// Without the check, this dial would match the proxy exemption.
			name:    "direct request to the proxy's own address is refused",
			url:     "{proxy}/path",
			wantErr: "refusing direct request to proxy address",
		},
		{
			name:         "private IP literal destination is proxied when private IPs are allowed",
			allowPrivate: true,
			url:          "http://10.1.2.3/path",
			wantBody:     "proxied http://10.1.2.3/path",
			wantHits:     1,
		},
		{
			// The guard refuses in the dialer's Control hook, before any
			// connection to 10.1.2.3 is attempted.
			name:    "NO_PROXY destination dials directly and keeps the guard",
			noProxy: "10.0.0.0/8",
			url:     "http://10.1.2.3/path",
			wantErr: "refusing direct dial to \"10.1.2.3:80\"",
		},
		{
			name:    "loopback destination is never proxied and keeps the guard",
			url:     "http://127.0.0.1:1/path",
			wantErr: "refusing direct dial to \"127.0.0.1:1\"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := newForwardProxy(t, "")
			client := buildWithProxyEnv(t,
				NewHttpClientBuilder().
					WithInsecureAllowHTTP(true).
					WithPrivateIPs(tt.allowPrivate).
					WithProxyFromEnvironment(true),
				&httpproxy.Config{HTTPProxy: proxy.URL, NoProxy: tt.noProxy})

			body, err := get(t, client, strings.ReplaceAll(tt.url, "{proxy}", proxy.URL))
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantBody, body)
			}
			assert.Equal(t, tt.wantHits, proxy.hits.Load())
		})
	}
}

//nolint:paralleltest // sets the proxy environment
func TestBuild_ProxyFromEnvironment_HTTPSConnect(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream")
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, err := url.Parse(upstream.URL)
	require.NoError(t, err)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0o600))

	// example.com is in the httptest certificate and is never resolved
	// locally: the proxy tunnels it to the upstream, as a proxy that owns
	// DNS would.
	proxy := newForwardProxy(t, upstreamURL.Host)
	client := buildWithProxyEnv(t,
		NewHttpClientBuilder().WithCABundle(caPath).WithProxyFromEnvironment(true),
		&httpproxy.Config{HTTPSProxy: proxy.URL})

	body, err := get(t, client, "https://example.com:"+upstreamURL.Port()+"/")
	require.NoError(t, err)
	assert.Equal(t, "upstream", body)
	assert.Equal(t, int32(1), proxy.hits.Load())
}

func TestProxyDialAddrs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		cfg   httpproxy.Config
		wants []string
	}{
		{name: "no proxy configured", wants: []string{}},
		{
			name:  "explicit ports",
			cfg:   httpproxy.Config{HTTPProxy: "http://proxy:3128", HTTPSProxy: "http://proxy:3129"},
			wants: []string{"proxy:3128", "proxy:3129"},
		},
		{
			name:  "scheme-less value is read as http",
			cfg:   httpproxy.Config{HTTPSProxy: "proxy.internal:3128"},
			wants: []string{"proxy.internal:3128"},
		},
		{
			name:  "default ports by scheme",
			cfg:   httpproxy.Config{HTTPProxy: "http://a", HTTPSProxy: "https://b"},
			wants: []string{"a:80", "b:443"},
		},
		{
			name:  "socks5 default port",
			cfg:   httpproxy.Config{HTTPSProxy: "socks5://s"},
			wants: []string{"s:1080"},
		},
		{
			name:  "IPv6 literal",
			cfg:   httpproxy.Config{HTTPSProxy: "http://[fd00::1]:3128"},
			wants: []string{"[fd00::1]:3128"},
		},
		{
			name:  "Unicode host is stored in its IDNA ASCII form",
			cfg:   httpproxy.Config{HTTPSProxy: "http://bücher.internal:3128"},
			wants: []string{"xn--bcher-kva.internal:3128"},
		},
		{
			name:  "punycode host is stored unchanged",
			cfg:   httpproxy.Config{HTTPSProxy: "http://xn--bcher-kva.internal:3128"},
			wants: []string{"xn--bcher-kva.internal:3128"},
		},
		{
			// httpproxy ignores these values, so they are left out and their
			// dial stays guarded (fail closed).
			name:  "malformed values are left out",
			cfg:   httpproxy.Config{HTTPProxy: "%zz", HTTPSProxy: "/path"},
			wants: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := proxyDialAddrs(&tt.cfg)
			assert.Len(t, got, len(tt.wants))
			for _, want := range tt.wants {
				assert.Contains(t, got, want)
			}
		})
	}
}

// TestProxyDialAddr_IDNA pins that a Unicode and a punycode spelling of the
// same host give the same dial address, matching what net/http passes to
// DialContext. Without it a direct request to one spelling of the proxy host
// would miss the exemption lookup in proxyFunc while still reaching the
// exempt dial.
func TestProxyDialAddr_IDNA(t *testing.T) {
	t.Parallel()

	for _, rawURL := range []string{
		"https://bücher.internal:3128/",
		"https://xn--bcher-kva.internal:3128/",
	} {
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		assert.Equal(t, "xn--bcher-kva.internal:3128", proxyDialAddr(u), rawURL)
	}
}
