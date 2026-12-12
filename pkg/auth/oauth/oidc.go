// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package oauth provides OAuth 2.0 and OIDC authentication functionality.
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// DiscoverOIDCEndpoints discovers OAuth endpoints from an OIDC issuer.
//
// issuer originates from untrusted remote-server discovery in some callers
// (e.g. the CLI DCR flow's well-known fallback) and from an operator-supplied
// flag in others; blockPrivateIPs lets each caller apply its own SSRF policy
// (CWE-918) rather than this function silently choosing one for everyone.
func DiscoverOIDCEndpoints(
	ctx context.Context,
	issuer string,
	blockPrivateIPs bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	return discoverOIDCEndpointsWithClient(ctx, issuer, nil, false, blockPrivateIPs)
}

// DiscoverActualIssuer discovers the actual issuer from a URL that might be different from the issuer itself
// This is useful when the resource metadata points to a URL that hosts the authorization server metadata
// but the actual issuer identifier is different (e.g., Stripe's case)
//
// metadataURL originates from untrusted remote-server discovery. When
// blockPrivateIPs is true the default client refuses to dial private, loopback,
// or link-local addresses on every hop (SSRF guard); callers pass false when the
// operator-configured target is itself internal.
func DiscoverActualIssuer(
	ctx context.Context,
	metadataURL string,
	blockPrivateIPs bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	return discoverOIDCEndpointsWithClientAndValidation(ctx, metadataURL, nil, false, false, blockPrivateIPs)
}

// discoverOIDCEndpointsWithClient discovers OAuth endpoints from an OIDC
// issuer with a custom HTTP client (private for testing). blockPrivateIPs is
// only consulted when client is nil — a caller-supplied client carries its
// own dial policy.
func discoverOIDCEndpointsWithClient(
	ctx context.Context,
	issuer string,
	client networking.HTTPClient,
	insecureAllowHTTP bool,
	blockPrivateIPs bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	return discoverOIDCEndpointsWithClientAndValidation(ctx, issuer, client, true, insecureAllowHTTP, blockPrivateIPs)
}

// newOIDCDiscoveryTransport builds the transport used to fetch OIDC/OAuth
// discovery documents from an untrusted, remote-server-supplied issuer. The
// caller pairs it with a same-host redirect policy to prevent a 30x driving the
// host into an SSRF (CWE-918); when blockPrivateIPs is true it also refuses to
// dial private/loopback/link-local addresses on every hop (and disables
// keep-alive so a pooled connection cannot skip the per-dial check). Extracted
// so the pool bounds networking.SetIdleConnBounds applies stay unit-testable.
func newOIDCDiscoveryTransport(blockPrivateIPs bool) *http.Transport {
	transport := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	networking.SetIdleConnBounds(transport)
	if blockPrivateIPs {
		transport.DialContext = networking.NewPrivateIPBlockingDialContext()
		transport.DisableKeepAlives = true
	}
	return transport
}

// discoverOIDCEndpointsWithClientAndValidation discovers OAuth endpoints with optional issuer validation
//
//nolint:gocyclo // Function complexity justified by comprehensive OIDC discovery logic
func discoverOIDCEndpointsWithClientAndValidation(
	ctx context.Context,
	issuer string,
	client networking.HTTPClient,
	validateIssuer bool,
	insecureAllowHTTP bool,
	blockPrivateIPs bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {

	oidcURL, oauthURL, err := buildWellKnownURLs(issuer, insecureAllowHTTP)
	if err != nil {
		return nil, fmt.Errorf("failed to build well-known URLs: %w", err)
	}

	if client == nil {
		client = newOIDCDiscoveryClient(blockPrivateIPs)
	}

	try := func(urlStr string, oidc bool) (*oauthproto.OIDCDiscoveryDocument, error) {
		return fetchMetadataDocument(ctx, client, urlStr, issuer, validateIssuer, oidc, insecureAllowHTTP)
	}

	doc, err := try(oidcURL, true)
	if err == nil {
		// OIDC discovery succeeded. If registration_endpoint or the RFC 9207
		// flag is missing, the OAuth authorization server document may carry
		// them, so fetch it too.
		if doc.RegistrationEndpoint == "" || !doc.AuthorizationResponseIssParameterSupported {
			slog.Debug("OIDC discovery succeeded but registration_endpoint or the RFC 9207 flag is missing, " +
				"trying OAuth authorization server well-known URL")
			if oauthDoc, oauthErr := try(oauthURL, false); oauthErr == nil {
				mergeOAuthMetadata(doc, oauthDoc)
			}
		}
		return doc, nil
	}
	oidcErr := err
	doc, err = try(oauthURL, false)
	if err == nil {
		return doc, nil
	}
	oauthErr := err

	return nil, fmt.Errorf("unable to discover OIDC endpoints at %q or %q: OIDC error: %v, OAuth error: %v",
		oidcURL, oauthURL, oidcErr, oauthErr)
}

// mergeOAuthMetadata fills in what the OAuth authorization server document of
// the same issuer adds to its OIDC document. The RFC 9207 flag is merged
// whenever both documents name the same issuer, so a server that only
// advertises it in the OAuth document still has iss required. The registration
// endpoint, and with it the CIMD flag, is merged only when the OIDC document
// has none.
func mergeOAuthMetadata(doc, oauthDoc *oauthproto.OIDCDiscoveryDocument) {
	if oauthDoc.Issuer != doc.Issuer {
		if doc.RegistrationEndpoint == "" && oauthDoc.RegistrationEndpoint != "" {
			slog.Warn("Issuer mismatch between OIDC and OAuth discovery documents, not merging registration_endpoint",
				"oidc_issuer", doc.Issuer, "oauth_issuer", oauthDoc.Issuer)
		}
		return
	}
	if oauthDoc.AuthorizationResponseIssParameterSupported {
		doc.AuthorizationResponseIssParameterSupported = true
	}
	if doc.RegistrationEndpoint == "" && oauthDoc.RegistrationEndpoint != "" {
		doc.RegistrationEndpoint = oauthDoc.RegistrationEndpoint
		slog.Debug("Found registration_endpoint in OAuth authorization server metadata", "endpoint", doc.RegistrationEndpoint)
		// Merge CIMD support flag — some servers (e.g. Granola) only advertise
		// client_id_metadata_document_supported in the OAuth AS metadata, not
		// in the OIDC discovery document.
		if oauthDoc.ClientIDMetadataDocumentSupported {
			doc.ClientIDMetadataDocumentSupported = true
		}
		if len(doc.ScopesSupported) == 0 && len(oauthDoc.ScopesSupported) > 0 {
			doc.ScopesSupported = slices.Clone(oauthDoc.ScopesSupported)
		}
		if len(doc.GrantTypesSupported) == 0 && len(oauthDoc.GrantTypesSupported) > 0 {
			doc.GrantTypesSupported = slices.Clone(oauthDoc.GrantTypesSupported)
		}
	}
}

// DiscoverIssuerMetadata fetches the metadata issuer publishes at both of its
// well-known locations (OpenID Connect, then OAuth authorization server), with
// the same client and policy as DiscoverOIDCEndpoints, and returns every
// document that is valid and names issuer (RFC 8414 section 3.3). Unlike
// DiscoverOIDCEndpoints it does not stop at the first one, because an issuer
// may list different endpoints in each.
func DiscoverIssuerMetadata(
	ctx context.Context,
	issuer string,
	blockPrivateIPs bool,
) ([]*oauthproto.OIDCDiscoveryDocument, error) {
	oidcURL, oauthURL, err := buildWellKnownURLs(issuer, false)
	if err != nil {
		return nil, fmt.Errorf("failed to build well-known URLs: %w", err)
	}
	client := newOIDCDiscoveryClient(blockPrivateIPs)
	var docs []*oauthproto.OIDCDiscoveryDocument
	var errs []error
	for _, loc := range []struct {
		url  string
		oidc bool
	}{{oidcURL, true}, {oauthURL, false}} {
		doc, err := fetchMetadataDocument(ctx, client, loc.url, issuer, true, loc.oidc, false)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, errors.Join(errs...)
	}
	return docs, nil
}

// newOIDCDiscoveryClient is the default client for discovery documents: the
// transport of newOIDCDiscoveryTransport with same-host redirects only.
func newOIDCDiscoveryClient(blockPrivateIPs bool) *http.Client {
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     newOIDCDiscoveryTransport(blockPrivateIPs),
		CheckRedirect: networking.SameHostRedirectPolicy(),
	}
}

// fetchMetadataDocument fetches and validates one discovery document at urlStr.
// With validateIssuer the document must name issuer; otherwise it may name any.
func fetchMetadataDocument(
	ctx context.Context,
	client networking.HTTPClient,
	urlStr, issuer string,
	validateIssuer, oidc, insecureAllowHTTP bool,
) (*oauthproto.OIDCDiscoveryDocument, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", oauthproto.UserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", urlStr, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("Failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", urlStr, resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") {
		return nil, fmt.Errorf("%s: unexpected content-type %q", urlStr, ct)
	}

	// Limit response size to prevent DoS
	const maxResponseSize = 1024 * 1024 // 1MB
	var doc oauthproto.OIDCDiscoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: unexpected response: %w", urlStr, err)
	}
	expectedIssuer := issuer
	if !validateIssuer && doc.Issuer != "" {
		// When not validating, use the discovered issuer as the expected one
		expectedIssuer = doc.Issuer
	}
	if err := validateOIDCDocument(&doc, expectedIssuer, oidc, insecureAllowHTTP); err != nil {
		return nil, fmt.Errorf("%s: invalid metadata: %w", urlStr, err)
	}
	return &doc, nil
}

// validateOIDCDocument validates the OIDC discovery document.
// It delegates basic field presence validation to the shared doc.Validate() method,
// then performs additional security checks (issuer mismatch, URL HTTPS validation).
func validateOIDCDocument(
	doc *oauthproto.OIDCDiscoveryDocument,
	expectedIssuer string,
	oidc bool,
	insecureAllowHTTP bool,
) error {
	// Delegate basic field presence validation to the shared method. We pass
	// oidc=false because this legacy path handles jwks_uri separately below and
	// does not require response_types_supported. It nevertheless always creates
	// an interactive authorization request, so authorization_endpoint is required
	// regardless of the remote server's advertised grant types.
	if err := doc.Validate(false); err != nil {
		return err
	}
	if doc.AuthorizationEndpoint == "" {
		return oauthproto.ErrMissingAuthorizationEndpoint
	}

	// Require jwks_uri for OIDC (with specific error message)
	if oidc && doc.JWKSURI == "" {
		return fmt.Errorf("missing jwks_uri (OIDC requires it)")
	}

	// Security check: issuer must match expected value
	if doc.Issuer != expectedIssuer {
		return fmt.Errorf("issuer mismatch: expected %s, got %s", expectedIssuer, doc.Issuer)
	}

	// Security check: validate endpoint URLs (HTTPS required unless insecureAllowHTTP)
	endpoints := map[string]string{
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"jwks_uri":               doc.JWKSURI,
		"introspection_endpoint": doc.IntrospectionEndpoint,
	}

	if doc.UserinfoEndpoint != "" {
		endpoints["userinfo_endpoint"] = doc.UserinfoEndpoint
	}
	for name, endpoint := range endpoints {
		if endpoint != "" {
			if err := networking.ValidateEndpointURLWithInsecure(endpoint, insecureAllowHTTP); err != nil {
				return fmt.Errorf("invalid %s: %w", name, err)
			}
		}
	}
	return nil
}

// CreateOAuthConfigFromOIDC creates an OAuth config from OIDC discovery
func CreateOAuthConfigFromOIDC(
	ctx context.Context,
	issuer, clientID, clientSecret string,
	scopes []string,
	usePKCE bool,
	callbackPort int,
	resource string,
	blockPrivateIPs bool,
) (*Config, error) {
	return createOAuthConfigFromOIDCWithClient(
		ctx, issuer, clientID, clientSecret, scopes, usePKCE, callbackPort, resource, nil, blockPrivateIPs,
	)
}

// createOAuthConfigFromOIDCWithClient creates an OAuth config from OIDC discovery with a custom HTTP client (private for testing)
func createOAuthConfigFromOIDCWithClient(
	ctx context.Context,
	issuer, clientID, clientSecret string,
	scopes []string,
	usePKCE bool,
	callbackPort int,
	resource string,
	client networking.HTTPClient,
	blockPrivateIPs bool,
) (*Config, error) {
	// Discover OIDC endpoints (insecureAllowHTTP is false for OAuth config creation).
	doc, err := discoverOIDCEndpointsWithClient(ctx, issuer, client, false, blockPrivateIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to discover OIDC endpoints: %w", err)
	}

	// Default scopes for OIDC if none provided
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}

	// Enable PKCE by default if supported
	if !usePKCE && len(doc.CodeChallengeMethodsSupported) > 0 {
		for _, method := range doc.CodeChallengeMethodsSupported {
			if method == oauthproto.PKCEMethodS256 {
				usePKCE = true
				break
			}
		}
	}

	return &Config{
		ClientID:              clientID,
		ClientSecret:          clientSecret,
		AuthURL:               doc.AuthorizationEndpoint,
		IntrospectionEndpoint: doc.IntrospectionEndpoint,
		TokenURL:              doc.TokenEndpoint,
		// doc.Issuer was verified against issuer by the discovery above
		// (RFC 8414 section 3.3), so it is what authorization responses from
		// these endpoints must name in iss (RFC 9207).
		Issuer:              doc.Issuer,
		RequireIssParameter: doc.AuthorizationResponseIssParameterSupported,
		Scopes:              scopes,
		UsePKCE:             usePKCE,
		CallbackPort:        callbackPort,
		Resource:            resource,
	}, nil
}

func buildWellKnownURLs(issuer string, insecureAllowHTTP bool) (oidcURL, oauthURL string, err error) {
	// Parse issuer
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return "", "", fmt.Errorf("invalid issuer URL: %w", err)
	}

	// Enforce HTTPS except localhost or explicit override
	if issuerURL.Scheme != "https" &&
		!networking.IsLocalhost(issuerURL.Host) &&
		!insecureAllowHTTP {
		return "", "", fmt.Errorf("issuer must use HTTPS: %s (use insecureAllowHTTP for testing only)", issuer)
	}

	// Extract tenant/realm path (may be nested)
	tenant := strings.Trim(issuerURL.EscapedPath(), "/")

	// Base = scheme + host
	base := &url.URL{
		Scheme: issuerURL.Scheme,
		Host:   issuerURL.Host,
	}

	//
	// Build OIDC Discovery URL
	//   /{tenant}/.well-known/openid-configuration
	//
	oidc := *base
	oidc.Path = path.Join("/", tenant, oauthproto.WellKnownOIDCPath)
	oidcURL = oidc.String()

	//
	// Build OAuth AS Metadata URL
	//   /.well-known/oauth-authorization-server/{tenant}
	//
	oauth := *base
	oauth.Path = path.Join(oauthproto.WellKnownOAuthServerPath, tenant)
	oauthURL = oauth.String()

	return oidcURL, oauthURL, nil
}
