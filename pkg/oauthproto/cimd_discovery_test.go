// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CIMD discovery must not skip a usable metadata document in search of a DCR
// endpoint. The existing DCR entry point retains its opposite preference.
func TestDiscoverUpstreamMetadataForCIMDDoesNotPreferDCR(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	issuer := server.URL + "/tenants/acme"
	var requests atomic.Int32
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/.well-known/oauth-authorization-server/tenants/acme":
			writeJSONMetadata(w, AuthorizationServerMetadata{
				Issuer: issuer, TokenEndpoint: issuer + "/cimd-token",
				ClientIDMetadataDocumentSupported: true,
			})
		case "/tenants/acme/.well-known/openid-configuration":
			writeJSONMetadata(w, AuthorizationServerMetadata{
				Issuer: issuer, TokenEndpoint: issuer + "/dcr-token", RegistrationEndpoint: issuer + "/register",
			})
		default:
			http.NotFound(w, r)
		}
	})
	metadata, err := DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, server.Client(), false)
	require.NoError(t, err)
	require.Equal(t, issuer+"/cimd-token", metadata.TokenEndpoint)
	require.True(t, metadata.ClientIDMetadataDocumentSupported)
	require.Empty(t, metadata.RegistrationEndpoint)
	require.EqualValues(t, 1, requests.Load(), "a valid CIMD-only document must end discovery")

	legacy, err := FetchAuthorizationServerMetadata(context.Background(), issuer, server.Client())
	require.NoError(t, err)
	require.Equal(t, issuer+"/dcr-token", legacy.TokenEndpoint, "existing DCR discovery must retain its preference")
}

func TestDiscoverUpstreamMetadataForCIMDFromURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		body        func(string) string
		wantError   string
		wantSupport bool
	}{
		{name: "CIMD only metadata preserves exact issuer", body: func(issuer string) string {
			return `{"issuer":"` + issuer + `","client_id_metadata_document_supported":true}`
		}, wantSupport: true},
		{name: "CIMD capability is not required for discovery", body: func(issuer string) string {
			return `{"issuer":"` + issuer + `"}`
		}},
		{name: "issuer mismatch remains an error", body: func(string) string {
			return `{"issuer":"https://other.example.com","client_id_metadata_document_supported":true}`
		}, wantError: "issuer mismatch"},
		{name: "invalid metadata remains an error", body: func(string) string { return "{" }, wantError: "decode"},
		{name: "trailing JSON is rejected", body: func(issuer string) string {
			return `{"issuer":"` + issuer + `","client_id_metadata_document_supported":true} {}`
		}, wantError: "decode"},
		{name: "oversized metadata is rejected", body: func(issuer string) string {
			return `{"issuer":"` + issuer + `","client_id_metadata_document_supported":true,"padding":"` +
				strings.Repeat("x", discoveryMaxResponseSize) + `"}`
		}, wantError: "exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			issuer := server.URL + "/tenant/"
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/explicit-metadata", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body(issuer)))
			})
			metadata, err := DiscoverUpstreamMetadataForCIMDFromURL(
				context.Background(), server.URL+"/explicit-metadata", issuer, server.Client(), false)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				require.Nil(t, metadata)
				return
			}
			require.NoError(t, err)
			require.Equal(t, issuer, metadata.Issuer)
			require.Equal(t, tc.wantSupport, metadata.ClientIDMetadataDocumentSupported)
			require.Empty(t, metadata.RegistrationEndpoint)
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDIssuerCompatibility(t *testing.T) {
	t.Parallel()
	for _, fromURL := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit URL=%t", fromURL), func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name           string
				configuredPath string
				documentPath   string
				wantError      bool
			}{
				{name: "origin document adds slash", documentPath: "/"},
				{name: "origin document omits slash", configuredPath: "/"},
				{name: "tenant document adds slash", configuredPath: "/tenant", documentPath: "/tenant/", wantError: true},
				{name: "tenant document omits slash", configuredPath: "/tenant/", documentPath: "/tenant", wantError: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					server := httptest.NewServer(http.NotFoundHandler())
					t.Cleanup(server.Close)
					documentIssuer := server.URL + tc.documentPath
					server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						writeJSONMetadata(w, AuthorizationServerMetadata{
							Issuer: documentIssuer, ClientIDMetadataDocumentSupported: true,
						})
					})
					issuer := server.URL + tc.configuredPath
					var md *AuthorizationServerMetadata
					var err error
					if fromURL {
						md, err = DiscoverUpstreamMetadataForCIMDFromURL(
							context.Background(), server.URL+"/metadata", issuer, server.Client(), false)
					} else {
						md, err = DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, server.Client(), false)
					}
					if tc.wantError {
						require.ErrorContains(t, err, "issuer mismatch")
						require.Nil(t, md)
						return
					}
					require.NoError(t, err)
					require.Equal(t, documentIssuer, md.Issuer, "preserve the issuer spelling supplied by the primary document")
				})
			}
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDSupplementsRootIssuer(t *testing.T) {
	t.Parallel()
	for _, trailingSlash := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured trailing slash=%t", trailingSlash), func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			issuer := server.URL
			otherSpelling := server.URL + "/"
			if trailingSlash {
				issuer, otherSpelling = otherSpelling, issuer
			}
			var requests atomic.Int32
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case WellKnownOAuthServerPath:
					writeJSONMetadata(w, AuthorizationServerMetadata{
						Issuer: issuer, AuthorizationEndpoint: server.URL + "/authorize-primary",
						TokenEndpoint: server.URL + "/token-primary", CodeChallengeMethodsSupported: []string{PKCEMethodS256},
					})
				case WellKnownOIDCPath:
					writeJSONMetadata(w, AuthorizationServerMetadata{
						Issuer: otherSpelling, AuthorizationEndpoint: server.URL + "/authorize-secondary",
						TokenEndpoint: server.URL + "/token-secondary", CodeChallengeMethodsSupported: []string{"plain"},
						ClientIDMetadataDocumentSupported: true,
					})
				default:
					http.NotFound(w, r)
				}
			})
			md, err := DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, server.Client(), false)
			require.NoError(t, err)
			require.True(t, md.ClientIDMetadataDocumentSupported)
			require.Equal(t, issuer, md.Issuer)
			require.Equal(t, server.URL+"/authorize-primary", md.AuthorizationEndpoint)
			require.Equal(t, server.URL+"/token-primary", md.TokenEndpoint)
			require.Equal(t, []string{PKCEMethodS256}, md.CodeChallengeMethodsSupported)
			require.EqualValues(t, 2, requests.Load())
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDHTTPPolicy(t *testing.T) {
	t.Parallel()
	client := &http.Client{Transport: errSentinelTransport{}}
	for _, entry := range []struct {
		name  string
		fetch func(string, bool) (*AuthorizationServerMetadata, error)
	}{
		{name: "candidate discovery", fetch: func(issuer string, insecure bool) (*AuthorizationServerMetadata, error) {
			return DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, client, insecure)
		}},
		{name: "exact discovery URL", fetch: func(issuer string, insecure bool) (*AuthorizationServerMetadata, error) {
			return DiscoverUpstreamMetadataForCIMDFromURL(
				context.Background(), issuer+"/metadata", issuer, client, insecure)
		}},
	} {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name          string
				issuer        string
				insecure      bool
				wantTransport bool
			}{
				{name: "HTTP requires opt in", issuer: "http://idp.example.com/tenant"},
				{name: "HTTP opt in reaches supplied client", issuer: "http://idp.example.com/tenant",
					insecure: true, wantTransport: true},
				{name: "opt in does not permit FTP", issuer: "ftp://idp.example.com/tenant", insecure: true},
				{name: "HTTPS reaches supplied client by default", issuer: "https://idp.example.com/tenant", wantTransport: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					metadata, err := entry.fetch(tc.issuer, tc.insecure)
					require.Error(t, err)
					require.Nil(t, metadata)
					require.Equal(t, tc.wantTransport, errors.Is(err, errSentinelTransportFailure),
						"only permitted URLs may reach the supplied transport")
					if !tc.wantTransport {
						require.ErrorContains(t, err, "must use https")
					}
				})
			}
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDCandidateSelection(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		statuses    []int
		flags       []bool
		otherIssuer bool
		wantPrimary int
		wantFlag    bool
		wantError   bool
	}{
		{name: "first unavailable location falls through to OIDC insertion",
			statuses: []int{404, 200}, flags: []bool{false, true}, wantPrimary: 1, wantFlag: true},
		{name: "OIDC appending follows insertion", statuses: []int{404, 404, 200},
			flags: []bool{false, false, true}, wantPrimary: 2, wantFlag: true},
		{name: "all locations fail", statuses: []int{404, 404, 404}, wantError: true},
		{name: "only flag is supplemented", statuses: []int{200, 200}, flags: []bool{false, true}, wantFlag: true},
		{name: "different issuer cannot supplement flag", statuses: []int{200, 200, 404},
			flags: []bool{false, true}, otherIssuer: true},
		{name: "missing alternatives permit a negative capability result", statuses: []int{200, 404, 404}},
		{name: "supplementary server error cannot imply DCR", statuses: []int{200, 503, 404}, wantError: true},
		{name: "supplementary rate limit cannot imply DCR", statuses: []int{200, 429, 404}, wantError: true},
		{name: "supplementary request timeout cannot imply DCR", statuses: []int{200, 408, 404}, wantError: true},
		{name: "earlier request timeout cannot imply DCR", statuses: []int{408, 200, 404}, wantError: true},
		{name: "earlier server error cannot imply DCR", statuses: []int{503, 200, 404}, wantError: true},
		{name: "positive capability resolves earlier uncertainty", statuses: []int{503, 200},
			flags: []bool{false, true}, wantPrimary: 1, wantFlag: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			issuer := server.URL + "/tenant"
			paths := []string{
				"/.well-known/oauth-authorization-server/tenant",
				"/.well-known/openid-configuration/tenant",
				"/tenant/.well-known/openid-configuration",
			}
			var requests []string
			var requestsMu sync.Mutex
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestsMu.Lock()
				requests = append(requests, r.URL.Path)
				index := len(requests) - 1
				requestsMu.Unlock()
				if !assert.Less(t, index, len(tc.statuses), "unexpected discovery request") {
					http.Error(w, "unexpected location", http.StatusInternalServerError)
					return
				}
				assert.Equal(t, paths[index], r.URL.Path)
				if tc.statuses[index] != http.StatusOK {
					w.WriteHeader(tc.statuses[index])
					return
				}
				md := AuthorizationServerMetadata{
					Issuer:                        issuer,
					AuthorizationEndpoint:         fmt.Sprintf("%s/authorize-%d", server.URL, index),
					TokenEndpoint:                 fmt.Sprintf("%s/token-%d", server.URL, index),
					RegistrationEndpoint:          fmt.Sprintf("%s/register-%d", server.URL, index),
					CodeChallengeMethodsSupported: []string{fmt.Sprintf("pkce-%d", index)},
				}
				if index < len(tc.flags) {
					md.ClientIDMetadataDocumentSupported = tc.flags[index]
				}
				if tc.otherIssuer && index == 1 {
					md.Issuer = server.URL + "/other-tenant"
				}
				writeJSONMetadata(w, md)
			})

			md, err := DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, server.Client(), false)
			if tc.wantError {
				require.Error(t, err)
				require.Nil(t, md)
			} else {
				require.NoError(t, err)
				require.NotNil(t, md)
				assert.Equal(t, tc.wantFlag, md.ClientIDMetadataDocumentSupported)
				assert.Equal(t, fmt.Sprintf("%s/authorize-%d", server.URL, tc.wantPrimary), md.AuthorizationEndpoint)
				assert.Equal(t, fmt.Sprintf("%s/token-%d", server.URL, tc.wantPrimary), md.TokenEndpoint)
				assert.Equal(t, fmt.Sprintf("%s/register-%d", server.URL, tc.wantPrimary), md.RegistrationEndpoint)
				assert.Equal(t, []string{fmt.Sprintf("pkce-%d", tc.wantPrimary)}, md.CodeChallengeMethodsSupported)
			}
			requestsMu.Lock()
			assert.Equal(t, paths[:len(tc.statuses)], requests, "must not request a bare-origin tenant fallback")
			requestsMu.Unlock()
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDSkipsRefusedRedirect(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		target           string
		checkRedirect    func(*http.Request, []*http.Request) error
		wantLastResponse bool
	}{
		{name: "scheme", target: "http://idp.example.com/refused-target"},
		{name: "caller", target: "/refused-target", checkRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("caller rejected redirect")
		}},
		{name: "redirect limit", target: "/redirect-loop"},
		{name: "last response", target: "/refused-target", wantLastResponse: true,
			checkRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewTLSServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			issuer := server.URL + "/tenant"
			var refusedRequests atomic.Int32
			var finalLocationRequested atomic.Bool
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server/tenant":
					writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: issuer, TokenEndpoint: server.URL + "/primary-token"})
				case "/.well-known/openid-configuration/tenant":
					http.Redirect(w, r, tc.target, http.StatusFound)
				case "/redirect-loop":
					http.Redirect(w, r, "/redirect-loop", http.StatusFound)
				case "/refused-target":
					refusedRequests.Add(1)
					http.Error(w, "redirect target must not be requested", http.StatusInternalServerError)
				case "/tenant/.well-known/openid-configuration":
					finalLocationRequested.Store(true)
					http.NotFound(w, r)
				default:
					http.NotFound(w, r)
				}
			})
			client := server.Client()
			transport := client.Transport
			client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme == "http" {
					refusedRequests.Add(1)
					return nil, errSentinelTransportFailure
				}
				return transport.RoundTrip(r)
			})
			client.CheckRedirect = tc.checkRedirect
			md, err := DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, client, false)
			require.NoError(t, err, "a permanent redirect refusal must not leave CIMD support temporarily unknown")
			require.NotNil(t, md)
			require.False(t, md.ClientIDMetadataDocumentSupported)
			require.Equal(t, server.URL+"/primary-token", md.TokenEndpoint)
			require.True(t, finalLocationRequested.Load(), "discovery must continue after a refused redirect")
			require.Zero(t, refusedRequests.Load(), "a refused target must not receive a request")
			if tc.wantLastResponse {
				_, err = DiscoverUpstreamMetadataForCIMDFromURL(context.Background(),
					server.URL+"/.well-known/openid-configuration/tenant", issuer, client, false)
				require.ErrorContains(t, err, "HTTP 302", "ErrUseLastResponse must preserve Go's response-returning behavior")
				require.NotErrorIs(t, err, http.ErrUseLastResponse)
			}
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDSupplementaryTimeout(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	issuer := server.URL + "/tenant"
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-authorization-server/tenant" {
			writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: issuer})
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("supplementary lookup did not cancel")
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	md, err := DiscoverUpstreamMetadataForCIMD(ctx, issuer, server.Client(), false)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, md, "a partial lookup must not report unsupported CIMD")
}

func TestDiscoverUpstreamMetadataForCIMDPreservesEscapedTenant(t *testing.T) {
	t.Parallel()
	for _, tenant := range []string{"team%2Fblue", "team%252Fblue"} {
		t.Run(tenant, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			issuer := server.URL + "/" + tenant
			var requests []string
			var requestsMu sync.Mutex
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestsMu.Lock()
				requests = append(requests, r.URL.EscapedPath())
				requestsMu.Unlock()
				if strings.HasSuffix(r.URL.Path, WellKnownOIDCPath) {
					writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: issuer, ClientIDMetadataDocumentSupported: true})
					return
				}
				http.NotFound(w, r)
			})
			md, err := DiscoverUpstreamMetadataForCIMD(context.Background(), issuer, server.Client(), false)
			require.NoError(t, err)
			require.Equal(t, issuer, md.Issuer)
			requestsMu.Lock()
			defer requestsMu.Unlock()
			require.Equal(t, []string{
				"/.well-known/oauth-authorization-server/" + tenant,
				"/.well-known/openid-configuration/" + tenant,
				"/" + tenant + "/.well-known/openid-configuration",
			}, requests)
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDInputValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		issuer       string
		discoveryURL string
		insecure     bool
		nilClient    bool
	}{
		{name: "nil client", issuer: "https://idp.example.com", nilClient: true},
		{name: "issuer query", issuer: "https://idp.example.com?tenant=blue"},
		{name: "issuer empty query", issuer: "https://idp.example.com?"},
		{name: "issuer fragment", issuer: "https://idp.example.com#tenant"},
		{name: "loopback FTP", issuer: "ftp://127.0.0.1", insecure: true},
		{name: "explicit discovery cannot hide HTTP issuer", issuer: "http://idp.example.com",
			discoveryURL: "https://idp.example.com/discovery"},
		{name: "explicit discovery requires client", issuer: "https://idp.example.com",
			discoveryURL: "https://idp.example.com/discovery", nilClient: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := &http.Client{Transport: errSentinelTransport{}}
			if tc.nilClient {
				client = nil
			}
			var md *AuthorizationServerMetadata
			var err error
			if tc.discoveryURL != "" {
				md, err = DiscoverUpstreamMetadataForCIMDFromURL(
					context.Background(), tc.discoveryURL, tc.issuer, client, tc.insecure)
			} else {
				md, err = DiscoverUpstreamMetadataForCIMD(context.Background(), tc.issuer, client, tc.insecure)
			}
			require.Error(t, err)
			require.Nil(t, md)
			require.NotErrorIs(t, err, errSentinelTransportFailure, "invalid input must fail before issuing requests")
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDEndpointPolicy(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				endpoint  string
				insecure  bool
				wantError bool
			}{
				{name: "HTTPS endpoint query allowed", endpoint: "https://idp.example.com/endpoint?policy=blue"},
				{name: "endpoint fragment rejected", endpoint: "https://idp.example.com/endpoint#fragment", wantError: true},
				{name: "HTTP requires opt in", endpoint: "http://idp.example.com/endpoint", wantError: true},
				{name: "development HTTP opt in", endpoint: "http://idp.example.com/endpoint", insecure: true},
				{name: "HTTP loopback allowed", endpoint: "http://127.0.0.1/endpoint"},
				{name: "FTP loopback rejected", endpoint: "ftp://127.0.0.1/endpoint", insecure: true, wantError: true},
				{name: "absent endpoint does not make discovery invalid"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					server := httptest.NewTLSServer(http.NotFoundHandler())
					t.Cleanup(server.Close)
					server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						_, _ = fmt.Fprintf(w, `{"issuer":%q,%q:%q}`, server.URL, field, tc.endpoint)
					})
					md, err := DiscoverUpstreamMetadataForCIMDFromURL(
						context.Background(), server.URL+"/discovery", server.URL, server.Client(), tc.insecure)
					if tc.wantError {
						require.Error(t, err)
						require.Nil(t, md)
						return
					}
					require.NoError(t, err)
					require.NotNil(t, md)
				})
			}
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDExplicitDiscoveryQuery(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/metadata?p=signin%2Fblue", r.URL.RequestURI())
		writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: server.URL})
	})
	md, err := DiscoverUpstreamMetadataForCIMDFromURL(context.Background(),
		server.URL+"/metadata?p=signin%2Fblue", server.URL, server.Client(), false)
	require.NoError(t, err)
	require.Empty(t, md.JWKSURI, "plain OAuth2 discovery does not require OIDC keys")
}

func TestDiscoverUpstreamMetadataForCIMDRejectsRedirectDowngrade(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://idp.example.com/metadata?policy=blue", http.StatusFound)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	transport := client.Transport
	var insecureRequests atomic.Int32
	client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme == "http" {
			insecureRequests.Add(1)
			return nil, errSentinelTransportFailure
		}
		return transport.RoundTrip(r)
	})
	md, err := DiscoverUpstreamMetadataForCIMDFromURL(
		context.Background(), server.URL+"/metadata", server.URL, client, false)
	require.Error(t, err)
	require.Nil(t, md)
	require.Zero(t, insecureRequests.Load(), "the redirected request must be rejected before sending it")
}

func TestDiscoverUpstreamMetadataForCIMDRedirectPolicy(t *testing.T) {
	t.Parallel()
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprintf("caller rejects=%t", reject), func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(server.Close)
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					http.Redirect(w, r, "/metadata?policy=blue", http.StatusFound)
					return
				}
				assert.Equal(t, "policy=blue", r.URL.RawQuery)
				writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: server.URL})
			})
			callerErr := errors.New("caller rejected redirect")
			var checks atomic.Int32
			checkRedirect := func(r *http.Request, _ []*http.Request) error {
				checks.Add(1)
				assert.Equal(t, "policy=blue", r.URL.RawQuery)
				if reject {
					return callerErr
				}
				return nil
			}
			client := server.Client()
			client.CheckRedirect = checkRedirect
			md, err := DiscoverUpstreamMetadataForCIMDFromURL(
				context.Background(), server.URL+"/start", server.URL, client, false)
			if reject {
				require.ErrorIs(t, err, callerErr)
				require.Nil(t, md)
			} else {
				require.NoError(t, err)
				require.NotNil(t, md)
			}
			require.EqualValues(t, 1, checks.Load(), "caller restriction must run before added checks")
			require.Equal(t, reflect.ValueOf(checkRedirect).Pointer(), reflect.ValueOf(client.CheckRedirect).Pointer(),
				"discovery must not replace the caller's redirect callback")
		})
	}
}

func TestDiscoverUpstreamMetadataForCIMDRedirectLimit(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/loop?policy=blue", http.StatusFound)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	md, err := DiscoverUpstreamMetadataForCIMDFromURL(
		context.Background(), server.URL+"/loop", server.URL, client, false)
	require.Error(t, err)
	require.Nil(t, md)
	require.EqualValues(t, 10, requests.Load(), "wrapping CheckRedirect must retain Go's default ten-request bound")
	require.Nil(t, client.CheckRedirect, "discovery must not install a policy on the caller's client")
}

func TestDiscoverUpstreamMetadataForCIMDClosesOversizedResponse(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	issuer := server.URL + "/tenant"
	var fallbackRequested atomic.Bool
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-authorization-server/tenant" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, strings.Repeat("x", discoveryMaxResponseSize+1))
			_ = http.NewResponseController(w).Flush()
			// This response deliberately never finishes. Reading past the size
			// limit during cleanup would consume the entire discovery deadline.
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
				t.Error("oversized discovery response was not closed")
			}
			return
		}
		fallbackRequested.Store(true)
		writeJSONMetadata(w, AuthorizationServerMetadata{Issuer: issuer, ClientIDMetadataDocumentSupported: true})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	md, err := DiscoverUpstreamMetadataForCIMD(ctx, issuer, server.Client(), false)
	require.NoError(t, err, "oversized response cleanup must not prevent the next discovery attempt")
	require.True(t, fallbackRequested.Load())
	require.True(t, md.ClientIDMetadataDocumentSupported)
}

func TestLegacyDiscoveryStillAcceptsTrailingJSON(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"registration_endpoint":%q} {}`, server.URL, server.URL+"/register")
	})
	md, err := FetchAuthorizationServerMetadataFromURL(
		context.Background(), server.URL+"/metadata", server.URL, server.Client())
	require.NoError(t, err)
	require.Equal(t, server.URL+"/register", md.RegistrationEndpoint)
}
