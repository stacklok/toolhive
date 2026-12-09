// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package cimd implements fetching and validation of OAuth 2.0 Client ID
// Metadata Documents (CIMD) per draft-ietf-oauth-client-id-metadata-document.
//
// This package is a sub-package of pkg/oauthproto and is allowed to import
// pkg/networking (for SSRF utilities) without violating the leaf-package
// invariant of the parent package.
package cimd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// ErrDocumentUnavailable marks a fetch failure in which the document host
// delivered no usable response or answered with a 5xx, 408, or 429 status: a
// resolver, dial, TLS, or SSRF-guard failure, a timeout, response headers over
// maxResponseHeaderBytes, a 200 whose body was cut short or stalled, a server
// error, a request timeout, or a rate limit.
// Nothing is known about the document itself in these cases, so a caller that
// holds an earlier copy may keep serving it for a bounded time of its own
// choosing. Every other failure is definitive and never carries this error: an
// invalid client_id URL, a 3xx or any other 4xx status (whatever happened to
// its body), an unexpected content type, a body that is not JSON, or a
// document that ValidateClientMetadataDocument rejects. Check with errors.Is.
var ErrDocumentUnavailable = errors.New("client metadata document unavailable")

// maxResponseHeaderBytes caps the response headers a document host may send.
// A metadata document needs only a handful of headers, while net/http would
// otherwise buffer up to about 10 MB of them per fetch before the body cap
// applies.
const maxResponseHeaderBytes = 64 << 10

// ClientMetadataDocument represents an OAuth 2.0 Client ID Metadata Document
// per draft-ietf-oauth-client-id-metadata-document.
type ClientMetadataDocument struct {
	// Required
	ClientID     string   `json:"client_id"`
	RedirectURIs []string `json:"redirect_uris"`

	// Recommended
	ClientName string `json:"client_name,omitempty"`
	LogoURI    string `json:"logo_uri,omitempty"`
	ClientURI  string `json:"client_uri,omitempty"`

	// Optional
	TosURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	// TokenEndpointAuthMethodsSupported is not part of the CIMD draft itself;
	// it is defined by OpenID Connect RP Metadata Choices 1.0 as the plural
	// counterpart of TokenEndpointAuthMethod, listing every method the client
	// supports while TokenEndpointAuthMethod names its preferred one. Live
	// clients (e.g. ChatGPT) publish it alongside a stricter singular
	// preference the client_id-issuing party does not control per-AS; the
	// decorator in pkg/authserver/storage uses it to negotiate a mutually
	// supported method instead of rejecting the document outright (#6278).
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ApplicationType                   string   `json:"application_type,omitempty"`
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris,omitempty"`
}

// forbiddenAuthMethods lists token_endpoint_auth_method values that MUST NOT
// appear in a CIMD document. Per the spec, CIMD clients may not use symmetric
// shared-secret methods because no pre-shared secret is ever established.
var forbiddenAuthMethods = []string{
	"client_secret_post",
	"client_secret_basic",
	"client_secret_jwt",
}

// FetchClientMetadataDocument fetches and validates a Client ID Metadata Document
// from the given URL. The URL must use the HTTPS scheme. A plain-http URL on a
// loopback host (localhost, 127.0.0.0/8, ::1) is accepted only when the caller
// passes allowHTTPLoopback, which must come from the server's own
// configuration (a local development or test server), never from the
// client_id; with it unset, such a URL is rejected before any connection is
// made. The document is fetched with a 5-second timeout,
// redirects disabled, a 64 KiB response-header cap, a 10 KB body cap, and SSRF
// protection via a per-dial IP check. After fetching,
// ValidateClientMetadataDocument is called and any validation error is returned. A failure in which the host delivered no
// usable response or answered 5xx, 408, or 429 wraps ErrDocumentUnavailable;
// see that error for the exact split between transient and definitive
// failures.
func FetchClientMetadataDocument(
	ctx context.Context, rawURL string, allowHTTPLoopback bool,
) (*ClientMetadataDocument, error) {
	httpLoopback, err := validateCIMDClientURL(rawURL, allowHTTPLoopback)
	if err != nil {
		return nil, err
	}

	result, err := networking.FetchJSON[ClientMetadataDocument](
		ctx,
		newCIMDHTTPClient(httpLoopback),
		rawURL,
		networking.WithMaxResponseSize(10*1024),
	)
	if err != nil {
		return nil, classifyFetchError(err)
	}

	doc := &result.Data
	if err := ValidateClientMetadataDocument(doc, rawURL); err != nil {
		return nil, err
	}

	return doc, nil
}

// classifyFetchError wraps a networking.FetchJSON failure, marking it with
// ErrDocumentUnavailable when the host delivered no usable response: a 5xx,
// 408, or 429 status, or an error before the status arrived or while reading
// a 200 body (every transport error is a net.Error; a body cut short is
// io.ErrUnexpectedEOF). A 408 or 429 describes the request's timing or the
// requester's rate, not the document, so it is transient here as it is in
// readModernEnvelope (pkg/vmcp/client/modern.go). FetchJSON reports a 3xx or
// 4xx whether or not its body arrived in full, so a 3xx and every other 4xx
// stay definitive, as does every error raised after a 200 body was read in
// full.
func classifyFetchError(err error) error {
	var httpErr *networking.HTTPError
	if errors.As(err, &httpErr) {
		code := httpErr.StatusCode
		if code >= http.StatusInternalServerError || code == http.StatusRequestTimeout ||
			code == http.StatusTooManyRequests {
			return fmt.Errorf("%w: %w", ErrDocumentUnavailable, err)
		}
		return fmt.Errorf("failed to fetch client metadata document: %w", err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: %w", ErrDocumentUnavailable, err)
	}
	return fmt.Errorf("failed to fetch client metadata document: %w", err)
}

// newCIMDHTTPClient builds an *http.Client for fetching CIMD documents.
// Keep-alive connections are disabled so the per-dial SSRF check fires on
// every request, and response headers are capped at maxResponseHeaderBytes.
// A custom DialContext permits loopback connections only when
// allowHTTPLoopback is set, which FetchClientMetadataDocument does only for a
// plain-http loopback URL the caller explicitly permitted; it rejects
// all other private/special-use ranges via networking.IsPrivateIP and dials by
// IP literal to prevent DNS-rebinding. A CheckRedirect hook prevents automatic
// redirect following.
//
// HttpClientBuilder.WithPrivateIPs(false) is not used here because it also
// blocks loopback addresses (127.0.0.0/8), which would block the
// server-enabled HTTP-loopback exception.
func newCIMDHTTPClient(allowHTTPLoopback bool) *http.Client {
	transport := &http.Transport{
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DisableKeepAlives:      true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("cimd: invalid dial address %q: %w", address, err)
			}
			ips, err := net.DefaultResolver.LookupHost(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("cimd: failed to resolve %q: %w", host, err)
			}
			for _, ipStr := range ips {
				ip := net.ParseIP(ipStr)
				if ip == nil {
					continue
				}
				// Private/special-use addresses are rejected unless this request
				// received the validated HTTP-loopback permission. Dial by IP literal
				// to prevent DNS-rebinding TOCTOU.
				if networking.IsPrivateIP(ip) && (!allowHTTPLoopback || !ip.IsLoopback()) {
					return nil, fmt.Errorf("cimd: refusing connection to private address %s", ipStr)
				}
				dialer := &net.Dialer{Timeout: 5 * time.Second}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ipStr, port))
			}
			return nil, fmt.Errorf("cimd: no valid address found for %q", host)
		},
	}

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		// CIMD §4: "The authorization server MUST NOT automatically follow
		// HTTP redirects when retrieving the client registration information."
		// Return the redirect response unchanged; FetchJSON will surface it
		// as a non-200 error.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return client
}

// validateCIMDClientURL enforces the client_id URL requirements from
// draft-ietf-oauth-client-id-metadata-document §3:
//   - MUST use https scheme (plain http on a loopback host only when
//     allowHTTPLoopback is set, for local development and tests)
//   - MUST contain a non-empty path component (not just "/")
//   - MUST NOT contain a fragment component
//   - MUST NOT contain userinfo (username or password)
//   - MUST NOT contain single-dot or double-dot path segments
//
// It returns true only when the fully validated URL is a plain-http loopback
// URL accepted under allowHTTPLoopback; valid HTTPS URLs and validation
// failures return false. The client_id alone never turns the exception on.
func validateCIMDClientURL(rawURL string, allowHTTPLoopback bool) (bool, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false, fmt.Errorf("client_id URL is not a valid URL: %w", err)
	}
	httpLoopback := parsed.Scheme == "http" && oauthproto.IsLoopbackHost(parsed.Hostname())
	if parsed.Scheme != "https" && (!allowHTTPLoopback || !httpLoopback) {
		if httpLoopback {
			return false, fmt.Errorf("client_id URL must use the https scheme "+
				"(plain http on a loopback host is not enabled on this server): %s", rawURL)
		}
		return false, fmt.Errorf("client_id URL must use the https scheme: %s", rawURL)
	}
	if parsed.Host == "" {
		return false, fmt.Errorf("client_id URL must contain a host")
	}
	if parsed.Fragment != "" {
		return false, fmt.Errorf("client_id URL must not contain a fragment component")
	}
	if parsed.User != nil {
		return false, fmt.Errorf("client_id URL must not contain userinfo (username or password)")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return false, fmt.Errorf("client_id URL must contain a non-empty path component")
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			return false, fmt.Errorf("client_id URL must not contain dot-segment path components")
		}
	}
	return httpLoopback, nil
}

// ValidateClientMetadataDocument validates a parsed ClientMetadataDocument
// against the URL it was fetched from. Per the CIMD draft spec, the
// client_id field must exactly equal the URL — no normalization is applied,
// because allowing normalization would permit subtle spoofing attacks where a
// document at URL A claims the identity of URL B.
func ValidateClientMetadataDocument(doc *ClientMetadataDocument, fetchedFrom string) error {
	if doc.ClientID == "" {
		return fmt.Errorf("client metadata document missing required field: client_id")
	}

	if len(doc.RedirectURIs) == 0 {
		return fmt.Errorf("client metadata document missing required field: redirect_uris")
	}

	if doc.ClientID != fetchedFrom {
		return fmt.Errorf("client_id %q does not match the URL it was fetched from %q", doc.ClientID, fetchedFrom)
	}

	for _, uri := range doc.RedirectURIs {
		if err := oauthproto.ValidateRedirectURI(uri, oauthproto.RedirectURIPolicyStrict); err != nil {
			return err
		}
	}

	// Only symmetric shared-secret auth methods are forbidden; asymmetric methods
	// (e.g. private_key_jwt, tls_client_auth, none) are permitted by the spec.
	if doc.TokenEndpointAuthMethod != "" {
		for _, forbidden := range forbiddenAuthMethods {
			if doc.TokenEndpointAuthMethod == forbidden {
				return fmt.Errorf("token_endpoint_auth_method %q is not permitted in a CIMD document: "+
					"symmetric shared-secret methods cannot be used without pre-registration", forbidden)
			}
		}
	}

	return nil
}
