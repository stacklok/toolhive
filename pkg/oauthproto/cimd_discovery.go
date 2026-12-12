// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

var (
	errCIMDDiscoveryUnavailable = errors.New("CIMD capability lookup unavailable")
	errCIMDRedirectRefused      = errors.New("CIMD discovery redirect refused")
)

// DiscoverUpstreamMetadataForCIMD discovers an upstream authorization server's
// metadata so callers can decide whether to present a CIMD client ID. It does
// not fetch a client ID metadata document. Discovery follows MCP order: OAuth
// path insertion, OIDC path insertion, then OIDC path appending. Endpoints and
// PKCE capabilities come from the first valid issuer-matching document, using
// IssuersEqual (which permits a trailing slash difference for origin-only
// issuers). If it lacks CIMD support, only ClientIDMetadataDocumentSupported may
// be supplemented from another valid document with the same issuer.
//
// A successful result need not advertise CIMD. Before using public-client CIMD,
// callers must check that flag, S256 in CodeChallengeMethodsSupported, and the
// presence of AuthorizationEndpoint and TokenEndpoint. A registration endpoint
// is not required. If a transport, body-read, 408, 429 or 5xx failure leaves CIMD
// support unknown, discovery fails rather than enabling a transient DCR choice.
// Refused redirects and other permanent failures allow the search to continue.
//
// client is required and must enforce the caller's CA and private-address policy.
// A copy retains its transport and redirect restrictions; the supplied client is
// never modified. insecureAllowHTTP permits development HTTP, alongside loopback
// HTTP; it does not relax the HTTPS requirement for client metadata URLs.
func DiscoverUpstreamMetadataForCIMD(
	ctx context.Context, issuer string, client *http.Client, insecureAllowHTTP bool,
) (*AuthorizationServerMetadata, error) {
	policy := cimdDiscoveryPolicy{allowHTTP: insecureAllowHTTP}
	parsed, err := policy.issuer(issuer)
	if err != nil {
		return nil, err
	}
	httpClient, err := policy.httpClient(client)
	if err != nil {
		return nil, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()

	var primary *AuthorizationServerMetadata
	var attempts []error
	var unavailable bool
	for _, discoveryURL := range cimdDiscoveryURLs(parsed) {
		metadata, err := policy.fetch(fetchCtx, httpClient, discoveryURL, issuer)
		if err != nil {
			attempts = append(attempts, fmt.Errorf("%s: %w", discoveryURL, err))
			unavailable = unavailable || errors.Is(err, errCIMDDiscoveryUnavailable)
			continue
		}
		if primary == nil {
			primary = metadata
		}
		if metadata.ClientIDMetadataDocumentSupported {
			primary.ClientIDMetadataDocumentSupported = true
			return primary, nil
		}
	}
	if primary != nil && !unavailable {
		return primary, nil
	}
	return nil, fmt.Errorf("failed to discover CIMD authorization server metadata for issuer %q: %w",
		issuer, errors.Join(attempts...))
}

// DiscoverUpstreamMetadataForCIMDFromURL fetches upstream authorization server
// metadata only from the supplied discovery URL, preserving query parameters.
// It validates expectedIssuer with IssuersEqual, including its origin-only
// trailing slash allowance. Unlike candidate discovery, it does not supplement
// the CIMD flag from other documents. It shares the client, URL security,
// timeout and caller readiness requirements of DiscoverUpstreamMetadataForCIMD.
func DiscoverUpstreamMetadataForCIMDFromURL(
	ctx context.Context, discoveryURL, expectedIssuer string, client *http.Client, insecureAllowHTTP bool,
) (*AuthorizationServerMetadata, error) {
	policy := cimdDiscoveryPolicy{allowHTTP: insecureAllowHTTP}
	if _, err := policy.issuer(expectedIssuer); err != nil {
		return nil, err
	}
	if _, err := policy.scheme(discoveryURL); err != nil {
		return nil, fmt.Errorf("invalid discovery URL: %w", err)
	}
	httpClient, err := policy.httpClient(client)
	if err != nil {
		return nil, err
	}
	fetchCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	metadata, err := policy.fetch(fetchCtx, httpClient, discoveryURL, expectedIssuer)
	if err != nil {
		return nil, fmt.Errorf("fetch discovery document from %q: %w", discoveryURL, err)
	}
	return metadata, nil
}

type cimdDiscoveryPolicy struct {
	allowHTTP bool
}

func (p cimdDiscoveryPolicy) scheme(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("URL requires a host and must not contain userinfo")
	}
	switch u.Scheme {
	case schemeHTTPS:
		return u, nil
	case "http":
		if p.allowHTTP || IsLoopbackHost(u.Host) {
			return u, nil
		}
	}
	return nil, fmt.Errorf("URL must use https (got %q)", u.Scheme)
}

func (p cimdDiscoveryPolicy) issuer(raw string) (*url.URL, error) {
	u, err := p.scheme(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer: %w", err)
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("issuer must not contain a query or fragment")
	}
	return u, nil
}

func (p cimdDiscoveryPolicy) httpClient(client *http.Client) (*http.Client, error) {
	if client == nil {
		return nil, fmt.Errorf("CIMD discovery requires an HTTP client")
	}
	copyClient := *client
	checkRedirect := copyClient.CheckRedirect
	copyClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if checkRedirect != nil {
			if err := checkRedirect(req, via); err != nil {
				// Preserve net/http's special request to return the redirect
				// response without following it or treating it as an error.
				if err == http.ErrUseLastResponse {
					return err
				}
				return fmt.Errorf("%w: %w", errCIMDRedirectRefused, err)
			}
		} else if len(via) >= 10 {
			return fmt.Errorf("%w: stopped after 10 redirects", errCIMDRedirectRefused)
		}
		if _, err := p.scheme(req.URL.String()); err != nil {
			return fmt.Errorf("%w: %w", errCIMDRedirectRefused, err)
		}
		return nil
	}
	return &copyClient, nil
}

// cimdDiscoveryURLs preserves escaped tenant paths without path cleaning or
// decoding reserved characters, and removes duplicates for origin-only issuers.
func cimdDiscoveryURLs(issuer *url.URL) []string {
	tenant := strings.TrimSuffix(issuer.EscapedPath(), "/")
	origin := issuer.Scheme + "://" + issuer.Host
	paths := []string{
		WellKnownOAuthServerPath + tenant,
		WellKnownOIDCPath + tenant,
		tenant + WellKnownOIDCPath,
	}
	urls := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, candidate := range paths {
		if !seen[candidate] {
			urls = append(urls, origin+candidate)
			seen[candidate] = true
		}
	}
	return urls
}

func (p cimdDiscoveryPolicy) fetch(
	ctx context.Context, client *http.Client, discoveryURL, expectedIssuer string,
) (*AuthorizationServerMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errCIMDRedirectRefused) {
			return nil, fmt.Errorf("GET failed: %w", err)
		}
		return nil, fmt.Errorf("%w: GET failed: %w", errCIMDDiscoveryUnavailable, err)
	}
	defer func() {
		// Strict discovery deliberately does not drain rejected bodies: a hostile
		// or stalled response must not consume the remaining discovery deadline.
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close CIMD discovery response body", "error", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("HTTP %d", resp.StatusCode)
		if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode >= http.StatusInternalServerError {
			return nil, fmt.Errorf("%w: %w", errCIMDDiscoveryUnavailable, err)
		}
		return nil, err
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return nil, fmt.Errorf("unexpected content-type %q", resp.Header.Get("Content-Type"))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, discoveryMaxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %w", errCIMDDiscoveryUnavailable, err)
	}
	if len(raw) > discoveryMaxResponseSize {
		return nil, fmt.Errorf("discovery document exceeds %d bytes", discoveryMaxResponseSize)
	}
	var metadata AuthorizationServerMetadata
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if err := p.validateMetadata(&metadata, expectedIssuer); err != nil {
		return nil, err
	}
	return &metadata, nil
}

func (p cimdDiscoveryPolicy) validateMetadata(metadata *AuthorizationServerMetadata, expectedIssuer string) error {
	if !IssuersEqual(expectedIssuer, metadata.Issuer) {
		return fmt.Errorf("issuer mismatch (RFC 8414 §3.3): expected %q, got %q", expectedIssuer, metadata.Issuer)
	}
	for name, endpoint := range map[string]string{
		"authorization_endpoint": metadata.AuthorizationEndpoint,
		"token_endpoint":         metadata.TokenEndpoint,
		"jwks_uri":               metadata.JWKSURI,
	} {
		if endpoint == "" {
			continue
		}
		if _, err := p.scheme(endpoint); err != nil {
			return fmt.Errorf("invalid %s: %w", name, err)
		}
		if strings.Contains(endpoint, "#") {
			return fmt.Errorf("%s must not contain a fragment", name)
		}
	}
	return nil
}
